# app.py
import streamlit as st
import imaplib
import email
from email.header import decode_header
from email.utils import parsedate_to_datetime
import datetime
import re
import ipaddress
from collections import Counter
import pandas as pd
import pytz
import base64
import concurrent.futures
from typing import List

# ---------- Basic page ----------
st.set_page_config(page_title="Dynamic Multi-Account Inbox Comparator", layout="wide")
st.title("📧 Dynamic Multi-Account Inbox Comparator")

# ---------- Configurable defaults (no UI knobs shown) ----------
UID_SCAN_LIMIT = 2000  # how many recent UIDs to scan when using time windows
CHUNK_SIZE = 200       # how many UIDs to fetch per IMAP UID FETCH call

# ---------- Session state defaults ----------
if "creds_df" not in st.session_state:
    st.session_state.creds_df = pd.DataFrame([{"Email": "", "Password": ""}])
if "mailbox_data" not in st.session_state:
    st.session_state.mailbox_data = {}  # {email: {"last_uid":..., "df": DataFrame, "uid_date_cache": {uid: datetime}}}

# ---------- Helper constructors ----------
def get_empty_mailbox_structure():
    return {
        "last_uid": None,
        "df": pd.DataFrame(columns=[
            "UID", "Domain", "Subject", "From", "Message-ID", "Date", "Date_dt", "Blast/Sub ID", "Type", "IP", "SPF", "DKIM", "DMARC", "is_new"
        ]),
        "uid_date_cache": {} 
    }

def apply_default_index(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.index = range(1, len(df) + 1)
    df.index.name = "#"
    return df

# ---------- Utilities ----------
def decode_mime_words(s):
    if not s: return ""
    decoded = ''
    for word, enc in decode_header(s):
        if isinstance(word, bytes):
            try:
                decoded += word.decode(enc or 'utf-8', errors='ignore')
            except Exception:
                decoded += word.decode('utf-8', errors='ignore')
        else:
            decoded += word
    return decoded.strip()

def extract_domain_from_address(address):
    if not address: return "-"
    m = re.search(r'@([\w\.-]+)', address)
    return m.group(1).lower() if m else "-"

def extract_auth_results_from_headers(msg):
    auth = msg.get("Authentication-Results", "") or " ".join(f"{h}: {v}" for h, v in msg.items())
    spf = dkim = dmarc = 'neutral'
    m_spf = re.search(r'spf=(\w+)', auth, re.I)
    m_dkim = re.search(r'dkim=(\w+)', auth, re.I)
    m_dmarc = re.search(r'dmarc=(\w+)', auth, re.I)
    if m_spf: spf = m_spf.group(1).lower()
    if m_dkim: dkim = m_dkim.group(1).lower()
    if m_dmarc: dmarc = m_dmarc.group(1).lower()
    return spf, dkim, dmarc

def validate_ip(candidate):
    if not candidate:
        return None
    cleaned = candidate.strip().strip("[]();,<>")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None

def extract_sending_ip(msg):
    # 1. Priority: Received-SPF client-ip=... (present on Gmail even on fail/softfail/neutral)
    for spf_hdr in msg.get_all("Received-SPF", []) or []:
        m = re.search(r'client-ip=([^\s;]+)', str(spf_hdr), re.I)
        if m:
            ip = validate_ip(m.group(1))
            if ip:
                return ip

    # 2. Priority: External hop Received: from ... [IP] by mx.google.com
    received_headers = msg.get_all("Received", []) or []
    for rec in received_headers:
        rec_str = str(rec)
        if re.search(r'by\s+mx\.google\.com', rec_str, re.I):
            for bracket_val in re.findall(r'\[([^\]]+)\]', rec_str):
                ip = validate_ip(bracket_val)
                if ip:
                    return ip

    # 3. Priority: Authentication-Results / ARC-Authentication-Results designates <IP>
    for hdr_name in ("Authentication-Results", "ARC-Authentication-Results"):
        for auth_hdr in msg.get_all(hdr_name, []) or []:
            auth_str = str(auth_hdr)
            for pattern in (r'client-ip=([^\s;)]+)', r'designates\s+([^\s;)]+)'):
                m = re.search(pattern, auth_str, re.I)
                if m:
                    ip = validate_ip(m.group(1))
                    if ip:
                        return ip

    # 4. Fallback: First public IP in a Received: from ... [IP] header
    for rec in received_headers:
        rec_str = str(rec)
        if re.search(r'\bfrom\b', rec_str, re.I):
            for bracket_val in re.findall(r'\[([^\]]+)\]', rec_str):
                ip = validate_ip(bracket_val)
                if ip:
                    ip_obj = ipaddress.ip_address(ip)
                    if not (ip_obj.is_private or ip_obj.is_loopback):
                        return ip

    return "-"

# Sub-ID extraction
ID_RE = re.compile(
r'\b(GRM-[A-Za-z0-9.\-]+|GMFP-[A-Za-z0-9.\-]+|GTC-[A-Za-z0-9.\-]+|GRTC-[A-Za-z0-9.\-]+)\b',
re.I
)

def map_id_to_type(sub_id):
    if not sub_id: return "-"
    lid = sub_id.lower()
    if lid.startswith('grm'): return 'FPR'
    if lid.startswith('gmfp'): return 'FP'
    if lid.startswith('gtc'): return 'FPTC'
    if lid.startswith('grtc'): return 'FPRTC'
    return "-"


BLAST_ID_RE = re.compile(r'^[0-9][A-Za-z0-9]{11}$')


def is_valid_blast_id(value):
    return bool(value and BLAST_ID_RE.fullmatch(value.strip()))


def get_message_id_local_part(message_id):
    if not message_id:
        return ''
    value = message_id.strip().strip('<>')
    return value.rsplit('@', 1)[0] if '@' in value else value


def split_message_id_candidates(local_part):
    if not local_part:
        return []
    parts = [local_part]
    parts.extend(re.split(r'[_:|;,<>\s]+', local_part))
    return list(dict.fromkeys(p.strip() for p in parts if p and p.strip()))


def find_blast_ids_in_text(text):
    if not text:
        return []
    found = []
    for value in re.findall(r'(?<![A-Za-z0-9])[0-9][A-Za-z0-9]{11}(?![A-Za-z0-9])', text):
        value = value.lower()
        if value not in found:
            found.append(value)
    clean = text.strip()
    if is_valid_blast_id(clean) and clean.lower() not in found:
        found.append(clean.lower())
    return found


def extract_blast_id(message_id):
    if not message_id:
        return '-'
    found = []

    def add(value):
        if not value:
            return
        value = value.strip()
        if is_valid_blast_id(value):
            value = value.lower()
            if value not in found:
                found.append(value)
        for blast in find_blast_ids_in_text(value):
            if blast not in found:
                found.append(blast)

    local_part = get_message_id_local_part(message_id)
    if not local_part:
        return '-'

    add(local_part)

    for candidate in split_message_id_candidates(local_part):
        add(candidate)
        decoded = try_base64_variants(candidate)
        if decoded:
            add(decoded)
            for nested in re.split(r'[_:|;,<>\s]+', decoded):
                if not nested:
                    continue
                add(nested)
                nested_decoded = try_base64_variants(nested)
                if nested_decoded:
                    add(nested_decoded)

    return ', '.join(found) if found else '-'

def try_base64_variants(s):
    if not s or len(s) < 4: return None
    s = s.strip()
    if s.startswith('<') and s.endswith('>'): s = s[1:-1]
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        for pad in range(0,4):
            try:
                cand = s + ('=' * pad)
                decoded = decoder(cand)
                try:
                    text = decoded.decode('utf-8', errors='ignore')
                except Exception:
                    continue
                if text and text.strip():
                    return text
            except Exception:
                continue
    return None

def find_subid_in_text(txt):
    if not txt: return None
    m = ID_RE.search(txt)
    return m.group(1) if m else None

def format_date_to_ist_string(raw_date):
    if not raw_date: return "-", None
    try:
        dt = parsedate_to_datetime(raw_date)
    except Exception:
        return raw_date, None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    ist = pytz.timezone("Asia/Kolkata")
    dt_ist = dt.astimezone(ist)
    dt_ist_naive = dt_ist.replace(tzinfo=None)
    formatted = dt_ist.strftime("%d-%b-%Y %I:%M %p")
    return formatted, dt_ist_naive

def extract_subid_from_msg(msg):
    msg_id_raw = decode_mime_words(
        msg.get("Message-ID", "") or msg.get("Message-Id", "") or ""
    )

    prefixes = ("GRM-", "GMFP-", "GTC-", "GRTC-")

    if msg_id_raw:

        # split all possible separators
        tokens = re.split(r'[_:|;,<>\s@]+', msg_id_raw.strip('<>'))

        for token in tokens:

            if not token or len(token) < 6:
                continue

            # direct plain token
            if token.upper().startswith(prefixes):
                return token.strip(), map_id_to_type(token.strip())

            # decode token only
            decoded = try_base64_variants(token)

            if decoded:
                decoded = decoded.strip()

                # exact decoded token
                if decoded.upper().startswith(prefixes):
                    return decoded, map_id_to_type(decoded)

                # fallback regex inside token
                m = find_subid_in_text(decoded)
                if m:
                    return m, map_id_to_type(m)

    # fallback headers
    headers_str = " ".join(f"{h}:{v}" for h, v in msg.items())

    m = find_subid_in_text(headers_str)

    if m:
        return m, map_id_to_type(m)

    return None, "-"

def parse_fetch_parts_for_uid_and_date(fetch_response_parts) -> List[tuple]:
    results = []
    for part in fetch_response_parts:
        if not isinstance(part, tuple): continue
        header_bytes, body_bytes = part[0], part[1]
        try:
            meta = header_bytes.decode('utf-8', errors='ignore')
        except Exception:
            try:
                meta = str(header_bytes)
            except Exception:
                meta = ''
        uid_match = re.search(r'UID\s+(\d+)', meta)
        uid_str = uid_match.group(1) if uid_match else None
        raw_date = ""
        if body_bytes:
            try:
                body_text = body_bytes.decode('utf-8', errors='ignore')
            except Exception:
                body_text = str(body_bytes)
            m = re.search(r'Date:\s*(.+)', body_text, flags=re.I)
            if m:
                raw_date = m.group(1).strip()
        if uid_str:
            results.append((uid_str, raw_date))
    return results

# ---------- Core fetch function (Optimized for O(1) Incremental & Limits) ----------
def fetch_inbox_emails_single(email_addr, password, last_uid=None, fetch_type='incremental', fetch_n=None, fetch_unit='emails', uid_scan_limit=UID_SCAN_LIMIT, chunk_size=CHUNK_SIZE):
    results = []
    new_last_uid = last_uid
    try:
        email_addr = email_addr.strip()
        password = password.strip()
        imap = imaplib.IMAP4_SSL("imap.gmail.com")
        imap.login(email_addr, password)
        imap.select("inbox")

        uids = []
        
        # O(1) Fetch utilizing UID limits
        if fetch_type == 'incremental' and last_uid is not None:
            next_uid = int(last_uid) + 1
            status, data = imap.uid('search', None, f'UID {next_uid}:*')
            if status == 'OK' and data and data[0]:
                raw_uids = data[0].split()
                # Ensure IMAP doesn't return the highest UID if sequence is out of bounds
                uids = [u for u in raw_uids if int(u.decode()) >= next_uid]
                
        elif fetch_unit == 'emails' and fetch_n:
            status, data = imap.uid('search', None, 'ALL')
            if status == 'OK' and data and data[0]:
                all_uids = data[0].split()
                uids = all_uids[-int(fetch_n):]
                
        elif fetch_unit in ('hours','minutes') and fetch_n:
            ist = pytz.timezone("Asia/Kolkata")
            now_ist = datetime.datetime.now(ist).replace(tzinfo=None)
            if fetch_unit == 'hours':
                cutoff = now_ist - datetime.timedelta(hours=int(fetch_n))
            else:
                cutoff = now_ist - datetime.timedelta(minutes=int(fetch_n))

            status, data = imap.uid('search', None, 'ALL')
            if status == 'OK' and data and data[0]:
                all_uids = data[0].split()
                uids_to_check = all_uids[-uid_scan_limit:] if len(all_uids) > uid_scan_limit else all_uids
                matched_uids = []
                for i in range(0, len(uids_to_check), chunk_size):
                    chunk = uids_to_check[i:i+chunk_size]
                    uid_seq = b','.join(chunk)
                    try:
                        res, fdata = imap.uid('fetch', uid_seq, '(BODY.PEEK[HEADER.FIELDS (DATE)])')
                    except Exception:
                        for u in chunk:
                            try:
                                uid_str = u.decode()
                                r, md = imap.uid('fetch', uid_str, '(BODY.PEEK[HEADER.FIELDS (DATE)])')
                                if r != 'OK' or not md: continue
                                parsed = parse_fetch_parts_for_uid_and_date(md)
                                for (uid_s, raw_date) in parsed:
                                    if not raw_date: continue
                                    _, dt = format_date_to_ist_string(raw_date)
                                    if dt and dt >= cutoff:
                                        matched_uids.append(uid_s.encode())
                            except Exception:
                                continue
                        continue

                    parsed = parse_fetch_parts_for_uid_and_date(fdata)
                    for uid_str, raw_date in parsed:
                        if not raw_date: continue
                        _, dt = format_date_to_ist_string(raw_date)
                        if dt and dt >= cutoff:
                            matched_uids.append(uid_str.encode())
                uids = matched_uids
        else:
            ist = pytz.timezone("Asia/Kolkata")
            today_ist = datetime.datetime.now(ist).strftime("%d-%b-%Y")
            status, data = imap.uid('search', None, f'(SINCE "{today_ist}")')
            if status == 'OK' and data and data[0]:
                uids = data[0].split()

        if not uids:
            imap.logout()
            return pd.DataFrame(results), new_last_uid

        # Batch-fetch matched uids
        fetch_uid_bytes = uids
        for i in range(0, len(fetch_uid_bytes), chunk_size):
            chunk = fetch_uid_bytes[i:i+chunk_size]
            uid_seq = b','.join(chunk)
            try:
                res, fdata = imap.uid('fetch', uid_seq, '(BODY.PEEK[HEADER])')
            except Exception:
                for u in chunk:
                    try:
                        uid_s = u.decode()
                        r2, md2 = imap.uid('fetch', uid_s, '(BODY.PEEK[HEADER])')
                        if r2 != 'OK' or not md2 or not isinstance(md2[0], tuple): continue
                        msg = email.message_from_bytes(md2[0][1])
                        subject = decode_mime_words(msg.get("Subject","No Subject"))
                        from_h = decode_mime_words(msg.get("From","-"))
                        domain = extract_domain_from_address(from_h)
                        spf, dkim, dmarc = extract_auth_results_from_headers(msg)
                        sub_id, id_type = extract_subid_from_msg(msg)
                        message_id = decode_mime_words(msg.get("Message-ID", ""))
                        blast_id = extract_blast_id(message_id)
                        raw_date = msg.get("Date", "")
                        formatted, dt = format_date_to_ist_string(raw_date)
                        results.append({
                            "UID": uid_s,
                            "Domain": domain, "Subject": subject, "From": from_h,
                            "Message-ID": message_id,
                            "Date": formatted, "Date_dt": dt,
                            "Blast/Sub ID": (sub_id if sub_id else (blast_id if blast_id != "-" else "-")), "Type": id_type,
                            "IP": extract_sending_ip(msg), "SPF": spf, "DKIM": dkim, "DMARC": dmarc
                        })
                        if new_last_uid is None or (uid_s.isdigit() and int(uid_s) > int(new_last_uid)):
                            new_last_uid = uid_s
                    except Exception:
                        continue
                continue

            for part in fdata:
                if not isinstance(part, tuple): continue
                hdr_bytes = part[1]
                try:
                    msg = email.message_from_bytes(hdr_bytes)
                except Exception:
                    continue
                uid_found = None
                try:
                    meta = part[0].decode('utf-8', errors='ignore')
                    m = re.search(r'UID\s+(\d+)', meta)
                    if m: uid_found = m.group(1)
                except Exception:
                    uid_found = None
                    
                subject = decode_mime_words(msg.get("Subject", "No Subject"))
                from_h = decode_mime_words(msg.get("From", "-"))
                domain = extract_domain_from_address(from_h)
                spf, dkim, dmarc = extract_auth_results_from_headers(msg)
                sub_id, id_type = extract_subid_from_msg(msg)
                message_id = decode_mime_words(msg.get("Message-ID", ""))
                blast_id = extract_blast_id(message_id)
                raw_date = msg.get("Date", "")
                formatted, dt = format_date_to_ist_string(raw_date)
                uid_str = uid_found if uid_found else None
                if uid_str is None: continue
                
                results.append({
                    "UID": uid_str,
                    "Domain": domain, "Subject": subject, "From": from_h,
                    "Message-ID": message_id,
                    "Date": formatted, "Date_dt": dt,
                    "Blast/Sub ID": (sub_id if sub_id else (blast_id if blast_id != "-" else "-")), "Type": id_type,
                    "IP": extract_sending_ip(msg), "SPF": spf, "DKIM": dkim, "DMARC": dmarc
                })
                if new_last_uid is None or (uid_str.isdigit() and int(uid_str) > int(new_last_uid)):
                    new_last_uid = uid_str

        imap.logout()

    except Exception as e:
        # Pass exception back to the worker to handle thread-safely
        raise Exception(f"IMAP Error: {e}")

    df = pd.DataFrame(results)
    return df, new_last_uid

# ---------- Styling ----------
def highlight_new_rows(row):
    return ['background-color: #90EE90'] * len(row) if row.get("is_new", False) else [''] * len(row)

def highlight_presence_row(row):
    try:
        if str(row.get("Auth", "")).lower() != "pass":
            style = 'background-color: rgba(255, 0, 0, 0.15)'
            return [style] * len(row)
    except Exception:
        pass
    return highlight_new_rows(row)

# ---------- UI: accounts ----------
st.markdown("### 📋 Account Credentials")
st.info("Add accounts (App Password recommended for Gmail).")

column_config = {
    "Email": st.column_config.TextColumn("Email", width="medium", required=True),
    "Password": st.column_config.TextColumn("App Password", width="medium", required=True),
}
edited_df = st.data_editor(st.session_state.creds_df, num_rows="dynamic", column_config=column_config, key="editor", use_container_width=True, hide_index=False)
st.session_state.creds_df = edited_df

# ---------- Thread-Safe Fetch Worker ----------
def fetch_worker(email_addr, pwd, last_uid, fetch_type, fetch_n, fetch_unit):
    try:
        df, n_uid = fetch_inbox_emails_single(
            email_addr, pwd, last_uid=last_uid, 
            fetch_type=fetch_type, fetch_n=fetch_n, fetch_unit=fetch_unit,
            uid_scan_limit=UID_SCAN_LIMIT, chunk_size=CHUNK_SIZE
        )
        return email_addr, df, n_uid, None
    except Exception as e:
        return email_addr, pd.DataFrame(), last_uid, str(e)

# ---------- Exposed process_fetch (Parallelized) ----------
def process_fetch(fetch_type, fetch_n=None, fetch_unit='emails'):
    any_run = False
    
    # 1. Strip 'is_new' status globally before kicking off fresh fetch
    for email_addr, mailbox in st.session_state.mailbox_data.items():
        if "is_new" in mailbox["df"].columns:
            mailbox["df"]["is_new"] = False

    futures = []
    errors = []
    
    # 2. Spawn concurrent fetch threads
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        for i, r in st.session_state.creds_df.iterrows():
            email_addr = r.get("Email","").strip()
            pwd = r.get("Password","").strip()
            if not email_addr or not pwd:
                continue
                
            if email_addr not in st.session_state.mailbox_data:
                st.session_state.mailbox_data[email_addr] = get_empty_mailbox_structure()
                
            mailbox = st.session_state.mailbox_data[email_addr]
            futures.append(executor.submit(
                fetch_worker, email_addr, pwd, mailbox.get("last_uid"), fetch_type, fetch_n, fetch_unit
            ))

    # 3. Process completed threads and merge DataFrames
    for future in concurrent.futures.as_completed(futures):
        email_addr, df_new, new_uid, err = future.result()
        if err:
            errors.append(f"{email_addr}: {err}")
        elif df_new is not None and not df_new.empty:
            any_run = True
            df_new["is_new"] = True # Only this exact batch gets marked as new
            mailbox = st.session_state.mailbox_data[email_addr]
            mailbox["df"] = pd.concat([mailbox["df"], df_new], ignore_index=True).drop_duplicates(subset=["UID"], keep='last')
            mailbox["last_uid"] = new_uid

    if errors:
        for error in errors:
            st.error(error)

    return any_run

# ---------- One-line control bar ----------
st.markdown("---")
col_f1, col_f2, col_f3, col_f4 = st.columns([1.2, 1.2, 2.5, 1.2])

with col_f1:
    if st.button("🔄 Fetch New (incremental)"):
        ok = process_fetch('incremental')
        st.success("Fetched incremental emails." if ok else "No new emails found.")

with col_f2:
    fetch_n = st.number_input("N", min_value=1, value=100, step=1, label_visibility="collapsed", key="compact_fetch_n2")
    fetch_unit = st.selectbox("Unit", ["emails", "hours", "minutes"], index=2, label_visibility="collapsed", key="compact_unit2")
    if st.button("📥 Fetch Last N"):
        ok = process_fetch('last_n', fetch_n=fetch_n, fetch_unit=fetch_unit)
        st.success(f"Fetched last {fetch_n} {fetch_unit}." if ok else "No new emails found.")

with col_f3:
    non_empty = [r for _, r in st.session_state.creds_df.iterrows() if r.get("Email","").strip()]
    avail = max(1, len(non_empty))
    default_n = 4 if avail >=4 else avail
    required_accounts_count = st.number_input("Require Sub-ID presence in at least N accounts", min_value=1, max_value=avail, value=default_n, step=1, key="req_n")

with col_f4:
    if st.button("🗑️ Clear All"):
        st.session_state.mailbox_data = {}
        st.success("Cleared all fetched emails.")
        st.rerun()

st.markdown("---")

# ---------- Counts ----------
st.markdown("### 📊 Email Counts per Account")
if not st.session_state.mailbox_data:
    st.write("No data fetched yet.")
else:
    active_emails = list(st.session_state.mailbox_data.keys())
    if active_emails:
        cols = st.columns(len(active_emails))
        for i, em in enumerate(active_emails):
            mailbox = st.session_state.mailbox_data[em]
            total = len(mailbox["df"])
            newc = int(mailbox["df"]["is_new"].sum()) if "is_new" in mailbox["df"].columns else 0
            with cols[i]:
                st.metric(label=em.split('@')[0], value=total, delta=f"{newc} New" if newc>0 else None)

st.markdown("---")

# ---------- Build presence & asset maps ----------
all_keys = set()
email_presence_map = {}
new_email_keys = set()
valid_emails = [r["Email"] for _, r in st.session_state.creds_df.iterrows() if r["Email"] in st.session_state.mailbox_data]

asset_map = {} 

for email_addr in valid_emails:
    df_acc = st.session_state.mailbox_data[email_addr]["df"]
    keys = set()
    for _, row in df_acc.iterrows():
        key = (row["Domain"], row["Subject"], row["From"], row["SPF"], row["DKIM"], row["DMARC"], row.get("Blast/Sub ID","-"))
        keys.add(key)
        if row.get("is_new", False):
            new_email_keys.add(key)
        asset_key = (row.get("Domain","-"), row.get("From","-"), row.get("Subject","-"))
        asset = asset_map.setdefault(asset_key, {"accounts": set(), "identifiers": set(), "rows": []})
        asset["accounts"].add(email_addr)
        sid = row.get("Blast/Sub ID","-")
        if sid and sid != "-":
            asset["identifiers"].add(sid)
        asset["rows"].append({
            "account": email_addr,
            "UID": row.get("UID"),
            "Message-ID": row.get("Message-ID"),
            "Date": row.get("Date"),
            "Date_dt": row.get("Date_dt"),
            "Blast/Sub ID": sid or "-",
            "IP": row.get("IP", "-"),
            "SPF": row.get("SPF"),
            "DKIM": row.get("DKIM"),
            "DMARC": row.get("DMARC"),
            "is_new": bool(row.get("is_new", False))
        })
    email_presence_map[email_addr] = keys
    all_keys.update(keys)


def get_identifier_column_name(df):
    if df.empty:
        return "Blast/Sub ID"
    values = df["Blast/Sub ID"].dropna().astype(str).str.strip()
    values = values[values != "-"]
    if values.empty:
        return "Blast/Sub ID"
    subid_mask = values.str.match(r'^(GRM|GMFP|GTC|GRTC)-', case=False, na=False)
    subid_count = int(subid_mask.sum())
    blast_count = int((~subid_mask).sum())
    if subid_count > 0 and blast_count == 0:
        return "Sub ID"
    if blast_count > 0 and subid_count == 0:
        return "Blast ID"
    return "Blast/Sub ID"


# Determine visible identifier label from the current fetched dataset.
identifier_frames = []
for em in valid_emails:
    df_tmp = st.session_state.mailbox_data[em]["df"]
    if not df_tmp.empty and "Blast/Sub ID" in df_tmp.columns:
        identifier_frames.append(df_tmp["Blast/Sub ID"])

if identifier_frames:
    identifier_series = pd.concat(identifier_frames, ignore_index=True)
    identifier_column_name = get_identifier_column_name(pd.DataFrame({"Blast/Sub ID": identifier_series}))
else:
    identifier_column_name = "Blast/Sub ID"

# ---------- TOP: Identifier table ----------
st.subheader(f"🔎 Identifier Consensus (≥ {required_accounts_count} accounts)")

identifier_rows = []
for (domain, from_val, subject), info in asset_map.items():
    if len(info["accounts"]) < required_accounts_count:
        continue
    for identifier in sorted(list(info["identifiers"])):
        identifier_rows_for_asset = [r for r in info["rows"] if (r.get("Blast/Sub ID") or "-") == identifier]
        identifier_accounts = {r["account"] for r in identifier_rows_for_asset}
        if len(identifier_accounts) < required_accounts_count:
            continue

        all_auth_pass = True
        for r in identifier_rows_for_asset:
            if not (str(r.get("SPF","")).lower() == "pass" and str(r.get("DKIM","")).lower() == "pass" and str(r.get("DMARC","")).lower() == "pass"):
                all_auth_pass = False
                break
        if not all_auth_pass:
            continue

        latest_dt = None
        latest_str = "-"
        any_new = False
        for r in identifier_rows_for_asset:
            dt = r.get("Date_dt")
            if dt is not None and (latest_dt is None or dt > latest_dt):
                latest_dt = dt
                latest_str = r.get("Date") or latest_str
            if r.get("is_new", False):
                any_new = True

        ips = sorted({r["IP"] for r in identifier_rows_for_asset if r["IP"] and r["IP"] != "-"})
        row = {"Domain": domain, "From": from_val, "Subject": subject, "Identifier": identifier, "Time (IST)": latest_str, "IP": ", ".join(ips) or "-", "is_new": any_new}
        for em in valid_emails:
            row[em.split('@')[0]] = "✅" if em in identifier_accounts else "❌"
        ip_counts = Counter(ip for _, ip in sorted({(r["account"], r["IP"]) for r in identifier_rows_for_asset if r["IP"] and r["IP"] != "-"}))
        delivery_counts = " - ".join(map(str, [len(identifier_accounts)] + [count for _, count in ip_counts.most_common()]))
        row = {"Domain": domain, "From": from_val, "Subject": subject, "Identifier": identifier, "Time (IST)": latest_str, "Total - IP counts": delivery_counts, "is_new": any_new}
        identifier_rows.append((latest_dt, row))

identifier_rows_sorted = [r for _,r in sorted(identifier_rows, key=lambda x: (x[0] is None, x[0]), reverse=True)]
if identifier_rows_sorted:
    identifier_df = pd.DataFrame(identifier_rows_sorted)
    per_acc_cols = [e.split('@')[0] for e in valid_emails]
    display_cols = ["Domain","From","Subject",identifier_column_name,"Time (IST)","IP"] + per_acc_cols + ["is_new"]
    display_cols = ["Domain","From","Subject",identifier_column_name,"Time (IST)","Total - IP counts", "is_new"]
    identifier_df = identifier_df.rename(columns={"Identifier": identifier_column_name})
    identifier_df = apply_default_index(identifier_df.reindex(columns=display_cols, fill_value="-"))
    st.dataframe(identifier_df.style.apply(highlight_new_rows, axis=1), hide_index=False, column_config={"is_new": None}, use_container_width=True)
else:
    st.info(f"No identifiers that meet the threshold of {required_accounts_count} accounts with all auths passing.")

st.markdown("---")

# ---------- MIDDLE: Presence table ----------
qualifying_identifiers = {}
for (domain, from_val, subject), info in asset_map.items():
    if len(info["accounts"]) < required_accounts_count:
        continue
    for identifier in info["identifiers"]:
        identifier_rows_for_asset = [r for r in info["rows"] if (r.get("Blast/Sub ID") or "-") == identifier]
        identifier_accounts = {r["account"] for r in identifier_rows_for_asset}
        if len(identifier_accounts) >= required_accounts_count:
            qualifying_identifiers.setdefault((domain, from_val, subject), []).append(identifier)

rows = []
if all_keys:
    sorted_keys = sorted(list(all_keys), key=lambda k: (k not in new_email_keys, k[0], k[1]))
    for (domain, subject, from_val, spf, dkim, dmarc, identifier) in sorted_keys:
        latest_dt = None
        latest_str = "-"
        auth_pass_for_row = True
        ips = set()
        for em in valid_emails:
            df_acc = st.session_state.mailbox_data[em]["df"]
            matches = df_acc[
                (df_acc["Domain"]==domain) & (df_acc["Subject"]==subject) & (df_acc["From"]==from_val) & (df_acc["Blast/Sub ID"]==identifier)
            ]
            for _, m in matches.iterrows():
                ip = m.get("IP", "-")
                if ip and ip != "-":
                    ips.add(ip)
                dt = m.get("Date_dt")
                if dt is not None and (latest_dt is None or dt > latest_dt):
                    latest_dt = dt
                    latest_str = m.get("Date") or latest_str
                if not (str(m.get("SPF","")).lower() == "pass" and str(m.get("DKIM","")).lower() == "pass" and str(m.get("DMARC","")).lower() == "pass"):
                    auth_pass_for_row = False

        qual_key = (domain, from_val, subject)
        qual_list = qualifying_identifiers.get(qual_key, [])
        identifiers_cell = ", ".join(qual_list) if qual_list else "-"
        matching_rows = [r for r in asset_map[qual_key]["rows"] if r["Blast/Sub ID"] == identifier]
        ip_counts = Counter(ip for _, ip in sorted({(r["account"], r["IP"]) for r in matching_rows if r["IP"] and r["IP"] != "-"}))
        row = {
            "Domain": domain, "From": from_val, "Subject": subject, "Identifier (raw)": identifier,
            "Time (IST)": latest_str, "IP": ", ".join(sorted(ips)) or "-", "Auth": "Pass" if auth_pass_for_row else "Fail",
            "Time (IST)": latest_str, "Auth": "Pass" if auth_pass_for_row else "Fail",
            "Identifiers (qualifying)": identifiers_cell,
            "IP breakdown": ", ".join(f"{ip}: {count}" for ip, count in ip_counts.most_common()) or "-",
            "is_new": (domain, subject, from_val, spf, dkim, dmarc, identifier) in new_email_keys,
            "Date_dt_sort": latest_dt
        }
        for em in valid_emails:
            row[em.split('@')[0]] = "✅" if (domain, subject, from_val, spf, dkim, dmarc, identifier) in email_presence_map[em] else "❌"
        rows.append(row)
    
    presence_df = pd.DataFrame(rows)
    if "Date_dt_sort" in presence_df.columns:
        presence_df = presence_df.sort_values(by=["Date_dt_sort"], ascending=False, na_position='last', ignore_index=True)
        
with st.expander("📋 Email Presence Table (Newest on Top)"):
    st.subheader("📋 Email Presence Table (Newest on Top)")
    if not presence_df.empty:
        per_account_cols = [e.split('@')[0] for e in valid_emails]
        display_cols = ["Domain","From","Subject",f"{identifier_column_name} (raw)","Time (IST)","IP"] + per_account_cols + [f"{identifier_column_name}s (qualifying)","Auth","is_new"]
        presence_df = apply_default_index(presence_df.reindex(columns=display_cols, fill_value="-"))
        st.dataframe(presence_df.style.apply(highlight_presence_row, axis=1), hide_index=False, column_config={"is_new": None}, use_container_width=True)
    if all_keys:
        if not presence_df.empty:
            per_account_cols = [e.split('@')[0] for e in valid_emails]
            display_cols = ["Domain","From","Subject",f"{identifier_column_name} (raw)","Time (IST)","IP breakdown"] + per_account_cols + [f"{identifier_column_name}s (qualifying)","Auth","is_new"]
            presence_df = apply_default_index(presence_df.reindex(columns=display_cols, fill_value="-"))
            st.dataframe(presence_df.style.apply(highlight_presence_row, axis=1), hide_index=False, column_config={"is_new": None}, use_container_width=True)
        else:
            st.info("No presence rows to show.")
    else:
        st.info("No presence rows to show.")
else:
    st.info("No emails found in the active accounts.")
        st.info("No emails found in the active accounts.")

st.markdown("---")

# ---------- Raw per-account messages ----------
with st.expander("Show Individual Raw Messages"):
    for em in valid_emails:
        mailbox = st.session_state.mailbox_data[em]
        st.markdown(f"**{em}** — Stored: {len(mailbox['df'])}")
        if not mailbox["df"].empty:
            df_to_show = mailbox["df"].copy()
            df_to_show['UID_int'] = pd.to_numeric(df_to_show['UID'], errors='coerce')
            sorted_show = df_to_show.sort_values(by=["is_new","Date_dt","UID_int"], ascending=[False,False,False])
            st.dataframe(apply_default_index(sorted_show.drop(columns=['UID_int'])).style.apply(highlight_new_rows, axis=1), hide_index=False, use_container_width=True)
            st.dataframe(apply_default_index(sorted_show.drop(columns=['UID_int'])).style.apply(highlight_new_rows, axis=1), hide_index=False, use_container_width=True)
