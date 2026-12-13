# app.py
import streamlit as st
import imaplib
import email
from email.header import decode_header
from email.utils import parsedate_to_datetime
import datetime
import re
import ipaddress
import time
import hmac
import csv
import io
import hashlib
from collections import Counter, deque
import pandas as pd
import pytz
import base64
import concurrent.futures
from typing import List

# ---------- Basic page ----------
st.set_page_config(page_title="Dynamic Multi-Account Inbox Comparator", layout="wide")
st.title("📧 Dynamic Multi-Account Inbox Comparator")

try:
    config = st.secrets['app']
    master_password = config['master_password']
    accounts_tsv = config['accounts_tsv']
    if not isinstance(master_password, str) or not master_password.strip() or not isinstance(accounts_tsv, str):
        raise ValueError('Missing configuration')
except Exception:
    st.error('Configure app.master_password and app.accounts_tsv in Streamlit Secrets.')
    st.stop()

if not st.session_state.get('unlocked', False):
    with st.form('unlock'):
        entered = st.text_input('Master password', type='password')
        unlock = st.form_submit_button('Unlock')
    if unlock:
        if hmac.compare_digest(entered.encode('utf-8'), master_password.encode('utf-8')):
            st.session_state.unlocked = True
            st.rerun()
        else:
            st.error('Incorrect master password.')
    st.stop()

def parse_accounts_tsv(text):
    accounts = []
    seen = set()
    for line_number, row in enumerate(csv.reader(io.StringIO(text), delimiter='\t'), 1):
        if not row or all(not value.strip() for value in row):
            continue
        if line_number == 1 and len(row) == 2 and row[0].strip().lower() in ('email', 'gmail', 'email address') and row[1].strip().lower() in ('password', 'app password'):
            continue
        if len(row) != 2:
            raise ValueError(f'Row {line_number}: expected two columns (email and app password).')
        address, password = row[0].strip(), row[1].replace(' ', '').strip()
        if '@' not in address or not password:
            raise ValueError(f'Row {line_number}: email and app password are required.')
        if address.lower() in seen:
            raise ValueError(f'Row {line_number}: duplicate email address.')
        seen.add(address.lower())
        accounts.append({'Email': address, 'Password': password})
    return pd.DataFrame(accounts, columns=['Email', 'Password'])

try:
    all_accounts = parse_accounts_tsv(accounts_tsv)
except (ValueError, csv.Error) as exc:
    st.error(f'Check the accounts in Streamlit Secrets: {exc}')
    st.stop()

# ---------- Configurable defaults (no UI knobs shown) ----------
UID_SCAN_LIMIT = 2000  # how many recent UIDs to scan when using time windows
CHUNK_SIZE = 200       # how many UIDs to fetch per IMAP UID FETCH call
INBOX_FETCH_INTERVAL = 1200

def detection_period(elapsed, checkpoint=None):
    labels = {600: 'around 10 minutes', 1800: 'around 30 minutes', 3600: 'around 1 hour', 7200: 'around 2 hours'}
    if checkpoint in labels and abs(elapsed - checkpoint) <= 30:
        return labels[checkpoint]
    if elapsed <= 600:
        return 'within 10 minutes'
    if elapsed <= 1800:
        return 'between 10 and 30 minutes'
    if elapsed <= 3600:
        return 'between 30 minutes and 1 hour'
    if elapsed <= 7200:
        return 'between 1 and 2 hours'
    return 'after 2 hours'

def movement_key(event):
    def value(field):
        item = event.get(field)
        return str(item).strip() if item is not None and not pd.isna(item) else ''
    identifier = value('Blast/Sub ID')
    if identifier and identifier != '-':
        return ('identifier', identifier.casefold())
    message_id = value('Message-ID').strip('<>')
    if message_id and message_id != '-':
        local, separator, domain = message_id.rpartition('@')
        return ('message-id', local + separator + domain.lower() if separator else message_id)
    domain, sender, subject = value('Domain').casefold(), value('From').casefold(), value('Subject').casefold()
    if domain and domain != '-' and subject and subject not in ('-', 'no subject'):
        # shortcut: identical subjects on one domain can merge different sends; use identifiers when available.
        return ('sender-subject', domain, sender, subject)
    gmail_id = value('Gmail ID')
    return ('delivery', value('Account').casefold(), gmail_id if gmail_id and gmail_id != '-' else value('UID'))

def grouped_movements(events):
    groups = {}
    for event in events:
        key = movement_key(event)
        group = groups.setdefault(key, {'Domain': set(), 'IP': set(), 'Account': set(),
                                        'Subject': event.get('Subject', '-'),
                                        'Blast/Sub ID': event.get('Blast/Sub ID', '-'),
                                        'Detected': set(), 'Match': key[0]})
        for field in ('Domain', 'IP', 'Account', 'Detected'):
            item = event.get(field)
            if item is not None and not pd.isna(item) and str(item).strip() and str(item).strip() != '-':
                group[field].add(str(item).strip())
    return groups

def movement_statistics(observations, events):
    observations = [item for item in observations if movement_key(item)[0] == 'identifier']
    events = [item for item in events if movement_key(item)[0] == 'identifier']
    observed = grouped_movements(observations)
    moved = grouped_movements(events)
    observed_domain_accounts = {}
    moved_domain_accounts = {}
    for records, target in ((observations, observed_domain_accounts), (events, moved_domain_accounts)):
        for item in records:
            domain, account = item.get('Domain'), item.get('Account')
            if domain is None or account is None or pd.isna(domain) or pd.isna(account):
                continue
            domain, account = str(domain).strip(), str(account).strip()
            if domain and domain != '-' and account:
                target.setdefault((domain, movement_key(item)), set()).add(account)
    domains = {}
    messages = []
    for key, group in sorted(observed.items(), key=lambda item: item[0] in moved, reverse=True):
        moved_group = moved.get(key)
        moved_accounts = group['Account'] & moved_group['Account'] if moved_group else set()
        for domain in group['Domain']:
            totals = domains.setdefault(domain, [0, 0])
            totals[1] += 1
            pair = (domain, key)
            if observed_domain_accounts.get(pair, set()) & moved_domain_accounts.get(pair, set()):
                totals[0] += 1
        count = len(group['Account'])
        label = group['Blast/Sub ID'] if key[0] == 'identifier' else (key[1] if key[0] == 'message-id' else group['Subject'])
        messages.append({'Message': label, 'Moved / delivered': f'{len(moved_accounts)} / {count}',
                         'Moved %': f'{100 * len(moved_accounts) / count:.1f}%' if count else '—'})
    domain_rows = [{'Domain': domain, 'Moved / observed': f'{moved_count} / {total}',
                    'Moved %': f'{100 * moved_count / total:.1f}%'}
                   for domain, (moved_count, total) in sorted(domains.items())]
    return domain_rows, messages

def account_movement_stats(address, observations, events):
    observed = {movement_key({**item, 'Account': address}) for item in observations}
    moved = {movement_key(item) for item in events if item.get('Account') == address}
    return len(moved & observed), len(observed)

# ---------- Session state defaults ----------
if "mailbox_data" not in st.session_state:
    st.session_state.mailbox_data = {}  # {email: {"last_uid":..., "df": DataFrame, "uid_date_cache": {uid: datetime}}}

# ---------- Helper constructors ----------
def get_empty_mailbox_structure():
    return {
        "last_uid": None,
        "df": pd.DataFrame(columns=[
            "UID", "Gmail ID", "Domain", "Subject", "From", "Message-ID", "Date", "Date_dt", "Blast/Sub ID", "Type", "IP", "SPF", "DKIM", "DMARC", "is_new"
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
    for word, enc in decode_header(str(s)):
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
    auth = str(msg.get("Authentication-Results", "") or " ".join(f"{h}: {v}" for h, v in msg.items()))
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
def fetch_inbox_emails_single(email_addr, password, last_uid=None, fetch_type='incremental', fetch_n=None, fetch_unit='emails', uid_scan_limit=UID_SCAN_LIMIT, chunk_size=CHUNK_SIZE, connection=None):
    results = []
    new_last_uid = last_uid
    imap = connection
    try:
        email_addr = email_addr.strip()
        password = password.strip()
        if imap is None:
            imap = imaplib.IMAP4_SSL("imap.gmail.com")
            imap.login(email_addr, password)
        status, _ = imap.select("inbox", readonly=True)
        if status != "OK":
            raise RuntimeError("Cannot open Inbox")

        uids = []
        
        # O(1) Fetch utilizing UID limits
        if fetch_type in ('monitor_all', 'all') or (fetch_type == 'monitor_incremental' and last_uid is None):
            status, data = imap.uid('search', None, 'ALL')
            if status != 'OK':
                raise Exception('Unable to search inbox')
            uids = data[0].split() if data and data[0] else []
        elif fetch_type in ('incremental', 'monitor_incremental') and last_uid is not None:
            next_uid = int(last_uid) + 1
            status, data = imap.uid('search', None, f'UID {next_uid}:*')
            if status != 'OK':
                raise RuntimeError('Inbox incremental search failed')
            if status == 'OK' and data and data[0]:
                raw_uids = data[0].split()
                # Ensure IMAP doesn't return the highest UID if sequence is out of bounds
                uids = [u for u in raw_uids if int(u.decode()) >= next_uid]
                
        elif fetch_type == 'date_range':
            start_date, end_date = fetch_n
            since = start_date.strftime('%d-%b-%Y')
            before = (end_date + datetime.timedelta(days=1)).strftime('%d-%b-%Y')
            status, data = imap.uid('search', None, f'(SINCE {since} BEFORE {before})')
            if status != 'OK':
                raise Exception('Unable to search the selected date range')
            uids = data[0].split() if data and data[0] else []
        elif fetch_unit == 'emails' and fetch_n:
            status, data = imap.uid('search', None, 'ALL')
            if status != 'OK':
                raise RuntimeError('Inbox search failed')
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
            if status != 'OK':
                raise RuntimeError('Inbox search failed')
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
            return pd.DataFrame(results), new_last_uid

        # Batch-fetch matched uids
        pending = deque(uids[i:i + chunk_size] for i in range(0, len(uids), chunk_size))
        retry_counts = {}
        while pending:
            chunk = pending.popleft()
            uid_seq = b','.join(chunk)
            try:
                res, fdata = imap.uid('fetch', uid_seq, '(X-GM-MSGID BODY.PEEK[HEADER])')
                if res != 'OK' or fdata is None:
                    raise RuntimeError('Batch header fetch failed')
            except Exception as exc:
                if len(chunk) == 1:
                    raise RuntimeError(f'Cannot fetch inbox UID {chunk[0].decode()}: {exc}') from exc
                middle = len(chunk) // 2
                pending.appendleft(chunk[middle:])
                pending.appendleft(chunk[:middle])
                continue

            result_start = len(results)
            for part_index, part in enumerate(fdata):
                if not isinstance(part, tuple): continue
                meta_bytes = part[0]
                for following in fdata[part_index + 1:]:
                    if isinstance(following, tuple):
                        break
                    if isinstance(following, bytes):
                        meta_bytes += following
                hdr_bytes = part[1]
                try:
                    msg = email.message_from_bytes(hdr_bytes)
                except Exception:
                    continue
                uid_found = None
                try:
                    meta = meta_bytes.decode('utf-8', errors='ignore')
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
                    "UID": uid_str, "Gmail ID": (re.search(rb"X-GM-MSGID\s+(\d+)", meta_bytes, re.I).group(1).decode() if re.search(rb"X-GM-MSGID\s+(\d+)", meta_bytes, re.I) else ""),
                    "Domain": domain, "Subject": subject, "From": from_h,
                    "Message-ID": message_id,
                    "Date": formatted, "Date_dt": dt,
                    "Blast/Sub ID": (sub_id if sub_id else (blast_id if blast_id != "-" else "-")), "Type": id_type,
                    "IP": extract_sending_ip(msg), "SPF": spf, "DKIM": dkim, "DMARC": dmarc
                })
                if new_last_uid is None or (uid_str.isdigit() and int(uid_str) > int(new_last_uid)):
                    new_last_uid = uid_str
            missing = set(chunk) - {row['UID'].encode() for row in results[result_start:]}
            if missing:
                status, data = imap.uid('search', None, 'UID ' + b','.join(sorted(missing, key=int)).decode())
                if status != 'OK':
                    raise RuntimeError('Cannot verify missing inbox messages')
                remaining = set(data[0].split()) & missing if data and data[0] else set()
                for uid in remaining:
                    retry_counts[uid] = retry_counts.get(uid, 0) + 1
                    if retry_counts[uid] > 2:
                        raise RuntimeError(f'Cannot fetch inbox UID {uid.decode()} after retries')
                if remaining:
                    pending.appendleft(sorted(remaining, key=int))

    except Exception as e:
        # Pass exception back to the worker to handle thread-safely
        raise Exception(f"IMAP Error: {e}")
    finally:
        if imap is not None and connection is None:
            try:
                imap.logout()
            except Exception:
                pass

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
if st.sidebar.button('Lock app'):
    st.session_state.clear()
    st.rerun()
st.markdown('### Select accounts')
if all_accounts.empty:
    st.info('Add your accounts in Streamlit Secrets, then reload the app.')
selected_addresses = []
if not all_accounts.empty:
    account_columns = st.columns(min(3, len(all_accounts)))
    for index, account in all_accounts.iterrows():
        address = account['Email']
        key = 'account_' + hashlib.sha256(address.lower().encode('utf-8')).hexdigest()
        with account_columns[index % len(account_columns)]:
            if st.checkbox(address, value=False, key=key):
                selected_addresses.append(address)
st.session_state.selected_creds_df = all_accounts[all_accounts['Email'].isin(selected_addresses)].copy()
if all_accounts is not None and not all_accounts.empty and not selected_addresses:
    st.info('Select at least one account to fetch or monitor.')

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
    fetch_started = time.monotonic()
    any_run = False
    if st.session_state.selected_creds_df.empty:
        st.warning('Select at least one account first.')
        return False
    
    # 1. Strip 'is_new' status globally before kicking off fresh fetch
    for email_addr, mailbox in st.session_state.mailbox_data.items():
        if email_addr in set(st.session_state.selected_creds_df['Email']) and "is_new" in mailbox["df"].columns:
            mailbox["df"]["is_new"] = False

    futures = []
    errors = []
    
    # 2. Spawn concurrent fetch threads
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        seen_accounts = set()
        for i, r in st.session_state.selected_creds_df.iterrows():
            email_addr = r.get("Email","").strip()
            pwd = r.get("Password","").strip()
            if not email_addr or not pwd:
                continue
            if email_addr.lower() in seen_accounts:
                continue
            seen_accounts.add(email_addr.lower())
                
            if email_addr not in st.session_state.mailbox_data:
                st.session_state.mailbox_data[email_addr] = get_empty_mailbox_structure()
                
            mailbox = st.session_state.mailbox_data[email_addr]
            account_fetch_type = ('monitor_incremental' if fetch_type == 'monitor_all' and (mailbox.get('last_uid') is not None or email_addr in st.session_state.get('monitor_full_accounts', set())) else fetch_type)
            futures.append(executor.submit(
                fetch_worker, email_addr, pwd, mailbox.get("last_uid"), account_fetch_type, fetch_n, fetch_unit
            ))

    # 3. Process completed threads and merge DataFrames
    for future in concurrent.futures.as_completed(futures):
        email_addr, df_new, new_uid, err = future.result()
        if err:
            errors.append(f"{email_addr}: {err}")
            st.session_state.setdefault('last_new_counts', {})[email_addr] = None
        else:
            old_df = st.session_state.mailbox_data[email_addr]['df']
            known = set(old_df['UID'].astype(str)) if 'UID' in old_df.columns else set()
            st.session_state.setdefault('last_new_counts', {})[email_addr] = int((~df_new['UID'].astype(str).isin(known)).sum()) if not df_new.empty else 0
            if fetch_type == 'monitor_all':
                st.session_state.monitor_full_accounts.add(email_addr)
        if not err and df_new is not None and not df_new.empty:
            any_run = True
            mailbox = st.session_state.mailbox_data[email_addr]
            df_new["is_new"] = ~df_new['UID'].astype(str).isin(known)
            mailbox["df"] = pd.concat([mailbox["df"], df_new], ignore_index=True).drop_duplicates(subset=["UID"], keep='last')
            mailbox["last_uid"] = new_uid
            if 'monitor_states' not in st.session_state:
                st.session_state.monitor_states = {}
            account_states = st.session_state.monitor_states.setdefault(email_addr, {})
            seen_at = datetime.datetime.now(datetime.timezone.utc)
            for _, item in df_new.iterrows():
                gmail_id = str(item.get('Gmail ID', ''))
                if not gmail_id.isdigit():
                    continue
                old = account_states.get(gmail_id, {})
                first_seen = old.get('first_seen', seen_at) if old.get('status') == 'inbox' else seen_at
                account_states[gmail_id] = {**(old if old.get('status') == 'inbox' else {}), 'status': 'inbox', 'message': item.to_dict(), 'first_seen': first_seen, 'last_seen': seen_at, 'spam_seen': old.get('spam_seen', False)}

    if errors:
        for error in errors:
            st.error(error)

    if fetch_type in ('incremental', 'last_n', 'date_range', 'all'):
        st.session_state.last_fetch_seconds = time.monotonic() - fetch_started
    return any_run

def check_spam_moves(email_addr, password, df, previous, cursor, connection=None):
    imap = connection or imaplib.IMAP4_SSL("imap.gmail.com")
    try:
        if connection is None:
            imap.login(email_addr, password)
        status, _ = imap.select("INBOX", readonly=True)
        if status != 'OK':
            raise RuntimeError('Cannot open Inbox')
        status, data = imap.uid('search', None, 'ALL')
        if status != 'OK':
            raise RuntimeError('Cannot search Inbox')
        inbox_uids = set(data[0].decode().split()) if data and data[0] else set()

        current = {}
        for _, row in df.iterrows():
            gmail_id = str(row.get('Gmail ID', '') or '')
            if gmail_id.isdigit() and str(row['UID']) in inbox_uids:
                current[gmail_id] = row.to_dict()
        updated = dict(previous)
        events = []
        now = datetime.datetime.now(datetime.timezone.utc)
        for gmail_id, item in current.items():
            old = previous.get(gmail_id, {})
            first_seen = old.get('first_seen', now) if old.get('status') == 'inbox' else now
            updated[gmail_id] = {'status': 'inbox', 'message': item, 'first_seen': first_seen, 'last_seen': now, 'spam_seen': old.get('spam_seen', False)}
        for gmail_id, state in previous.items():
            if gmail_id not in current and state['status'] == 'inbox':
                updated[gmail_id] = {**state, 'status': 'missing'}

        status, folders = imap.list()
        if status != 'OK':
            raise RuntimeError('Cannot list mail folders')
        spam_folder = None
        for folder in folders or []:
            if folder and re.search(rb'\\(?:Junk|Spam)(?:[ )])', folder, re.I):
                match = re.search(rb'^\([^)]*\)\s+(?:"[^"]*"|NIL)\s+(.+)$', folder)
                if match:
                    name = match.group(1).decode('ascii')
                    spam_folder = name if name.startswith('"') else '"' + name + '"'
                    break
        if not spam_folder:
            raise RuntimeError('Gmail Spam folder was not found or is not enabled for IMAP')
        status, _ = imap.select(spam_folder, readonly=True)
        if status != 'OK':
            raise RuntimeError('Cannot open Spam')
        _, validity_data = imap.response('UIDVALIDITY')
        _, next_data = imap.response('UIDNEXT')
        if not validity_data or not validity_data[0] or not next_data or not next_data[0]:
            raise RuntimeError('Spam UID validity or next UID unavailable')
        validity = validity_data[0].decode()
        next_uid = int(next_data[0])
        if cursor is not None and cursor['validity'] != validity:
            raise RuntimeError('Spam mailbox changed; use Clear All and restart monitoring to establish a new baseline')

        if cursor is None and not any(gmail_id not in current and state['status'] in ('inbox', 'missing') for gmail_id, state in previous.items()):
            return updated, events, {'validity': validity, 'last_uid': next_uid - 1}
        last_uid = cursor['last_uid'] if cursor is not None else 0
        if cursor is None:
            missing_ids = [gmail_id for gmail_id, state in previous.items() if gmail_id not in current and state['status'] in ('inbox', 'missing')]
            uids = []
            for offset in range(0, len(missing_ids), 50):
                batch = missing_ids[offset:offset + 50]
                criterion = 'OR ' * (len(batch) - 1) + ' '.join(f'X-GM-MSGID {gmail_id}' for gmail_id in batch)
                status, data = imap.uid('search', None, criterion)
                if status != 'OK':
                    raise RuntimeError('Cannot reconcile missing messages in Spam')
                uids.extend(data[0].split() if data and data[0] else [])
        else:
            status, data = imap.uid('search', None, f"UID {last_uid + 1}:*")
            if status != 'OK':
                raise RuntimeError('Cannot search new Spam messages')
            uids = [uid for uid in (data[0].split() if data and data[0] else []) if int(uid) > last_uid]
            missing_ids = [gmail_id for gmail_id, state in previous.items() if gmail_id.isdigit() and gmail_id not in current and state['status'] in ('inbox', 'missing')]
            for offset in range(0, len(missing_ids), 50):
                batch = missing_ids[offset:offset + 50]
                criterion = 'OR ' * (len(batch) - 1) + ' '.join(f'X-GM-MSGID {gmail_id}' for gmail_id in batch)
                status, data = imap.uid('search', None, criterion)
                if status != 'OK':
                    raise RuntimeError('Cannot reconcile missing messages in Spam')
                uids.extend(data[0].split() if data and data[0] else [])
            uids = list(dict.fromkeys(uids))
        spam_ids = set()
        for offset in range(0, len(uids), CHUNK_SIZE):
            chunk = uids[offset:offset + CHUNK_SIZE]
            status, parts = imap.uid('fetch', b','.join(chunk), '(UID X-GM-MSGID)')
            if status != 'OK' or parts is None:
                raise RuntimeError('Cannot fetch new Spam message IDs')
            found_uids = set()
            for part in parts:
                meta = part[0] if isinstance(part, tuple) else part
                if not isinstance(meta, bytes):
                    continue
                match = re.search(rb'X-GM-MSGID\s+(\d+)', meta, re.I)
                uid_match = re.search(rb'UID\s+(\d+)', meta, re.I)
                if match and uid_match:
                    spam_ids.add(match.group(1).decode())
                    found_uids.add(uid_match.group(1))
            if found_uids != set(chunk):
                raise RuntimeError('Incomplete Spam message ID response; will retry')

        for gmail_id, state in previous.items():
            if state.get('spam_seen') and gmail_id not in current and gmail_id not in spam_ids:
                status, data = imap.uid('search', None, 'X-GM-MSGID', gmail_id)
                if status != 'OK':
                    raise RuntimeError('Cannot verify previously observed Spam message')
                if data and data[0]:
                    spam_ids.add(gmail_id)
        for gmail_id in spam_ids:
            state = previous.get(gmail_id)
            if not state or state['status'] not in ('inbox', 'missing'):
                continue
            if gmail_id in current:
                updated[gmail_id]['spam_seen'] = True
                continue
            item = state['message']
            first_seen = state.get('first_seen', now)
            elapsed = max(0, int((now - first_seen).total_seconds()))
            period = detection_period(elapsed, state.get('scheduled_checkpoint'))
            events.append({'Detected': period,
                           'Account': email_addr, 'Domain': item['Domain'], 'IP': item.get('IP', '-'),
                           'From': item.get('From', '-'), 'Subject': item['Subject'],
                           'Blast/Sub ID': item['Blast/Sub ID'], 'Message-ID': item.get('Message-ID', ''), 'Gmail ID': gmail_id})
            updated[gmail_id] = {**state, 'status': 'spam', 'detection_period': period}
        return updated, events, {'validity': validity, 'last_uid': max([next_uid - 1 if cursor is None else last_uid] + [int(uid) for uid in uids])}
    finally:
        if connection is None:
            try:
                imap.logout()
            except Exception:
                pass

def monitor_account(address, password, df, last_uid, previous, cursor, fetch_new):
    imap = imaplib.IMAP4_SSL('imap.gmail.com')
    try:
        imap.login(address, password)
        states = dict(previous)
        merged = df.copy()
        new_count = None
        if fetch_new:
            new_df, last_uid = fetch_inbox_emails_single(address, password, last_uid=last_uid,
                                                          fetch_type='monitor_incremental', connection=imap)
            if 'is_new' in merged.columns:
                merged['is_new'] = False
            known = set(merged['UID'].astype(str)) if 'UID' in merged.columns else set()
            new_count = int((~new_df['UID'].astype(str).isin(known)).sum()) if not new_df.empty else 0
            if not new_df.empty:
                new_df['is_new'] = ~new_df['UID'].astype(str).isin(known)
                merged = pd.concat([merged, new_df], ignore_index=True).drop_duplicates(subset=['UID'], keep='last')
                seen_at = datetime.datetime.now(datetime.timezone.utc)
                for _, item in new_df.iterrows():
                    gmail_id = str(item.get('Gmail ID', ''))
                    if gmail_id.isdigit():
                        old = states.get(gmail_id, {})
                        first_seen = old.get('first_seen', seen_at) if old.get('status') == 'inbox' else seen_at
                        states[gmail_id] = {**(old if old.get('status') == 'inbox' else {}), 'status': 'inbox', 'message': item.to_dict(), 'first_seen': first_seen,
                                            'last_seen': seen_at, 'spam_seen': old.get('spam_seen', False)}
        states, events, cursor = check_spam_moves(address, password, merged, states, cursor, connection=imap)
        return merged, last_uid, states, events, cursor, new_count
    finally:
        try:
            imap.logout()
        except Exception:
            pass

# ---------- One-line control bar ----------
st.markdown("---")
col_f1, col_monitor, col_f2, col_f3, col_f4 = st.columns([1.4, 1.2, 1.2, 2.5, 1.2])

with col_f1:
    if st.button("🔄 Fetch New (incremental)"):
        ok = process_fetch('incremental')
        st.session_state.manual_check_pending = True
        st.success("Fetched incremental emails." if ok else "No new emails found.")
    if st.button('Check for moves now'):
        st.session_state.manual_check_pending = True

with col_monitor:
    st.markdown('**Monitoring**')
    monitor_enabled = st.checkbox('Monitor moves', value=False, key='monitor_enabled')
    progress_slot = st.empty()

with col_f2:
    fetch_unit = st.selectbox("Fetch", ["emails", "hours", "minutes", "date range", "all"], index=2, key="compact_unit2")
    if fetch_unit == 'date range':
        today = datetime.datetime.now(pytz.timezone('Asia/Kolkata')).date()
        fetch_n = st.date_input('Date range (inclusive)', value=(today, today), max_value=today)
    elif fetch_unit == 'all':
        fetch_n = None
    else:
        fetch_n = st.number_input("N", min_value=1, value=200, step=1, key="compact_fetch_n2")
    if st.button("📥 Fetch"):
        if fetch_unit == 'date range' and len(fetch_n) != 2:
            st.error('Select both a start and end date.')
        else:
            mode = 'date_range' if fetch_unit == 'date range' else ('all' if fetch_unit == 'all' else 'last_n')
            ok = process_fetch(mode, fetch_n=fetch_n, fetch_unit=fetch_unit)
            st.success("Fetched emails." if ok else "No emails found.")

with col_f3:
    non_empty = [r for _, r in st.session_state.selected_creds_df.iterrows() if r.get("Email","").strip()]
    avail = max(1, len(non_empty))
    default_n = 4 if avail >=4 else avail
    if st.session_state.get('req_n', default_n) > avail:
        st.session_state.req_n = avail
    required_accounts_count = st.number_input("Require Sub-ID presence in at least N accounts", min_value=1, max_value=avail, value=default_n, step=1, key="req_n")

with col_f4:
    if st.button("🗑️ Clear All"):
        st.session_state.mailbox_data = {}
        st.session_state.monitor_states = {}
        st.session_state.spam_events = []
        st.session_state.spam_cursors = {}
        st.session_state.last_new_counts = {}
        st.session_state.last_move_counts = {}
        st.session_state.monitor_full_accounts = set()
        st.session_state.inbox_next = None
        st.session_state.pop('monitor_last', None)
        st.success("Cleared all fetched emails.")
        st.rerun()

st.markdown("---")

counts_slot = st.container()

col_monitor.caption('Checks Inbox and moves every 20 minutes while enabled and this session is open.')
if 'monitor_states' not in st.session_state:
    st.session_state.monitor_states = {}
if 'spam_events' not in st.session_state:
    st.session_state.spam_events = []
if 'spam_cursors' not in st.session_state:
    st.session_state.spam_cursors = {}
if 'monitor_was_enabled' not in st.session_state:
    st.session_state.monitor_was_enabled = False
if monitor_enabled and not st.session_state.monitor_was_enabled:
    st.session_state.inbox_next = time.monotonic() + INBOX_FETCH_INTERVAL if selected_addresses else None
st.session_state.monitor_was_enabled = monitor_enabled
active_accounts = frozenset(str(r.get('Email', '')).strip().lower() for _, r in st.session_state.selected_creds_df.iterrows()
                            if str(r.get('Email', '')).strip() and str(r.get('Password', '')).strip())
if active_accounts != st.session_state.get('monitor_known_accounts', frozenset()):
    st.session_state.monitor_known_accounts = active_accounts
    if active_accounts:
        if monitor_enabled and st.session_state.get('inbox_next') is None:
            st.session_state.inbox_next = time.monotonic() + INBOX_FETCH_INTERVAL
    else:
        st.session_state.inbox_next = None
inbox_deadline = st.session_state.get('inbox_next')
inbox_due = monitor_enabled and bool(active_accounts) and inbox_deadline is not None and time.monotonic() >= inbox_deadline
if inbox_due or st.session_state.get('manual_check_pending', False):
    check_started = time.monotonic()
    progress = progress_slot.progress(0, text='Monitoring accounts')
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {}
        seen_accounts = set()
        for _, account in st.session_state.selected_creds_df.iterrows():
            address = account.get('Email', '').strip()
            password = account.get('Password', '').strip()
            if not address or not password or address.lower() in seen_accounts:
                continue
            if address not in st.session_state.mailbox_data:
                if not inbox_due:
                    continue
                st.session_state.mailbox_data[address] = get_empty_mailbox_structure()
            seen_accounts.add(address.lower())
            mailbox_df = st.session_state.mailbox_data[address]['df']
            missing_ids = ~mailbox_df['Gmail ID'].fillna('').astype(str).str.fullmatch(r'\d+')
            if missing_ids.any():
                st.warning(f'{address}: {missing_ids.sum()} stored messages lack a Gmail ID and cannot be tracked.')
            mailbox = st.session_state.mailbox_data[address]
            future = executor.submit(monitor_account, address, password, mailbox_df, mailbox.get('last_uid'),
                                     st.session_state.monitor_states.get(address, {}),
                                     st.session_state.spam_cursors.get(address), inbox_due)
            futures[future] = address
        for completed, future in enumerate(concurrent.futures.as_completed(futures), 1):
            address = futures[future]
            try:
                merged, last_uid, states, events, cursor, new_count = future.result()
                st.session_state.mailbox_data[address]['df'] = merged
                st.session_state.mailbox_data[address]['last_uid'] = last_uid
                st.session_state.spam_cursors[address] = cursor
                st.session_state.monitor_states[address] = states
                st.session_state.spam_events.extend(events)
                if new_count is not None:
                    st.session_state.setdefault('last_new_counts', {})[address] = new_count
                st.session_state.setdefault('last_move_counts', {})[address] = len({movement_key(event) for event in events})
            except Exception as exc:
                st.session_state.setdefault('last_move_counts', {})[address] = None
                if inbox_due:
                    st.session_state.setdefault('last_new_counts', {})[address] = None
                st.error(f'{address}: Monitoring failed: {exc}')
            progress.progress(completed / len(futures), text=f'Monitored {completed}/{len(futures)} accounts')
    progress.empty()
    st.session_state.manual_check_pending = False
    st.session_state.last_move_check_seconds = time.monotonic() - check_started
    if inbox_due:
        failed = any(st.session_state.get('last_move_counts', {}).get(em) is None for em in selected_addresses)
        st.session_state.inbox_next = time.monotonic() + 60 if failed else max(check_started + INBOX_FETCH_INTERVAL, time.monotonic() + 5)
    st.session_state.monitor_last = datetime.datetime.now(pytz.timezone('Asia/Kolkata')).strftime('%d-%b-%Y %I:%M:%S %p')
elif not monitor_enabled:
    st.session_state.manual_check_pending = False

with counts_slot:
    st.markdown("### 📊 Email Counts per Account")
    if not selected_addresses:
        st.write("Select accounts to see their statistics.")
    else:
        cols = st.columns(max(1, len(selected_addresses)))
        for col, em in zip(cols, selected_addresses):
            with col:
                mailbox = st.session_state.mailbox_data.get(em)
                if mailbox is None:
                    st.metric(label=em.split('@')[0], value='—')
                    st.caption('Not fetched yet')
                    continue
                df = mailbox['df']
                st.metric(label=em.split('@')[0], value=len(df))
                new_count = st.session_state.get('last_new_counts', {}).get(em)
                moves = st.session_state.get('last_move_counts', {}).get(em)
                new_text = str(new_count) if new_count is not None else '—'
                move_text = str(moves) if moves is not None else '—'
                moved, observed = account_movement_stats(em, df.to_dict('records'), st.session_state.get('spam_events', []))
                percentage = f'{100 * moved / observed:.1f}%' if observed else '—'
                st.caption(f"Last: {new_text} new → {move_text} moved")
                st.caption(f"Moved: {moved} / {observed} ({percentage})")
        st.caption("Moved counts distinct messages ever detected in Spam for each account during this session. — means not checked or failed.")
    st.markdown('---')

if 'last_fetch_seconds' in st.session_state:
    col_f1.caption(f"Fetch: {st.session_state.last_fetch_seconds:.1f}s · Check: {st.session_state.get('last_move_check_seconds', 0):.1f}s")

last_check = st.session_state.get('monitor_last', 'Not checked yet')
col_monitor.caption(f'Last check: {last_check}' + (' IST' if last_check != 'Not checked yet' else ''))
if monitor_enabled and st.session_state.get('inbox_next') is not None:
    inbox_remaining = max(0, st.session_state.inbox_next - time.monotonic())
    inbox_time = datetime.datetime.now(pytz.timezone('Asia/Kolkata')) + datetime.timedelta(seconds=inbox_remaining)
    col_monitor.caption(f"Next automatic check: approximately {inbox_time.strftime('%d-%b-%Y %I:%M:%S %p')} IST")
if monitor_enabled and st.session_state.get('inbox_next') is not None:
    @st.fragment(run_every=10)
    def monitor_timer():
        deadline = st.session_state.get('inbox_next')
        if deadline is not None and time.monotonic() >= deadline:
            st.rerun()
    monitor_timer()
elif not monitor_enabled:
    st.write('Next automatic check: Off')

selected_events = [event for event in st.session_state.spam_events if event['Account'] in selected_addresses]
observations = []
for address in selected_addresses:
    mailbox = st.session_state.mailbox_data.get(address)
    if mailbox:
        for item in mailbox['df'].to_dict('records'):
            item['Account'] = address
            observations.append(item)
if observations:
    all_movement_groups = grouped_movements(selected_events)
    movement_groups = {key: group for key, group in all_movement_groups.items() if key[0] == 'identifier'}
    domain_rows, message_rows = movement_statistics(observations, selected_events)
    main_col, summary_col = st.columns([4, 1])
    with summary_col:
        st.write('Moves by domain')
        st.dataframe(pd.DataFrame(domain_rows, columns=['Domain', 'Moved %']), hide_index=True, height=200, use_container_width=True)
        st.write('Moves by message')
        st.dataframe(pd.DataFrame(message_rows, columns=['Message', 'Moved %']), hide_index=True, height=200, use_container_width=True)
        with st.expander('Moves by IP'):
            counts = Counter(value for group in all_movement_groups.values() for value in group['IP'])
            summary = pd.DataFrame(counts.most_common(), columns=['IP', 'Unique mails moved'])
            st.dataframe(summary, hide_index=True, use_container_width=True)
    with main_col:
        st.subheader('Detected inbox-to-spam moves')
        st.caption('Matched by Blast/Sub ID only. Domain % is moved messages ÷ observed messages; message % is moved accounts ÷ observed accounts. Selected accounts and fetched mail in this session are included.')
        rows = [{'Domain': ', '.join(sorted(group['Domain'])) or '-',
                 'Subject': group['Subject'], 'Blast/Sub ID': group['Blast/Sub ID'],
                 'Moved accounts': len(group['Account']), 'Accounts': ', '.join(sorted(group['Account'])),
                 'IPs': ', '.join(sorted(group['IP'])) or '-', 'Detected': ', '.join(sorted(group['Detected'])) or '-'}
                for group in movement_groups.values()]
        if rows:
            st.dataframe(pd.DataFrame(rows[::-1]), hide_index=True, use_container_width=True)
        else:
            st.info('No inbox-to-spam moves with a Blast/Sub ID detected yet.')
else:
    col_f1.caption('No moves detected yet.')

st.markdown('---')

# ---------- Build presence & asset maps ----------
valid_emails = list(dict.fromkeys(r["Email"] for _, r in st.session_state.selected_creds_df.iterrows() if r["Email"] in st.session_state.mailbox_data))

identifier_groups = {}
for email_addr in valid_emails:
    df_acc = st.session_state.mailbox_data[email_addr]["df"]
    for _, row in df_acc.iterrows():
        sid = row.get("Blast/Sub ID", "-")
        if not sid or sid == "-":
            continue
        entry = row.to_dict()
        entry["account"] = email_addr
        identifier_groups.setdefault(sid, []).append(entry)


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
st.caption("Counts use the last observed Inbox status. Detection periods show when the app found a move; the exact move time is unknown.")

identifier_rows = []
for identifier, matching_rows in identifier_groups.items():
    latest_by_account = {}
    for item in matching_rows:
        previous = latest_by_account.get(item["account"])
        if previous is None or int(item["UID"]) > int(previous["UID"]):
            latest_by_account[item["account"]] = item
    selected = list(latest_by_account.values())
    inbox_selected = []
    for item in selected:
        account_states = st.session_state.monitor_states.get(item['account'], {})
        message_state = account_states.get(str(item.get('Gmail ID', '')))
        if message_state is None or message_state.get('status') == 'inbox':
            inbox_selected.append(item)
    if len(inbox_selected) < required_accounts_count:
        continue
    if not all(str(item.get(auth, "")).lower() == "pass" for item in inbox_selected for auth in ("SPF", "DKIM", "DMARC")):
        continue

    latest = max(selected, key=lambda item: (pd.notna(item.get("Date_dt")), item.get("Date_dt") if pd.notna(item.get("Date_dt")) else datetime.datetime.min))
    row = {"Domain": latest["Domain"], "From": latest["From"], "Subject": latest["Subject"],
           "Identifier": identifier, "Time (IST)": latest["Date"],
           "is_new": any(item.get("is_new", False) for item in selected)}
    statuses = Counter()
    inbox_ips = []
    for em in valid_emails:
        item = latest_by_account.get(em)
        if item is None:
            row[em.split('@')[0]] = "-"
            continue
        gmail_id = str(item.get("Gmail ID", ""))
        state = st.session_state.monitor_states.get(em, {}).get(gmail_id)
        status = state["status"] if state else "not checked"
        statuses[status] += 1
        ip = item.get("IP")
        ip_label = ip if ip and ip != '-' else 'No IP'
        if status == 'inbox':
            row[em.split('@')[0]] = ip_label
            if ip and ip != '-':
                inbox_ips.append(ip)
        elif status == 'spam':
            row[em.split('@')[0]] = f"Moved to Spam / {ip_label} / detected {state.get('detection_period', 'time unavailable')}"
        elif status in ('missing', 'other'):
            row[em.split('@')[0]] = '✕'
        else:
            row[em.split('@')[0]] = f"Inbox at fetch / {ip_label}"
            if ip and ip != '-':
                inbox_ips.append(ip)
    ip_counts = Counter(inbox_ips)
    ip_count_text = ', '.join(str(count) for _, count in ip_counts.most_common()) or '-'
    row["Total (IP counts)"] = f"{statuses['inbox'] + statuses['not checked']} ({ip_count_text})"
    row["IP breakdown"] = ", ".join(f"{ip}: {count}" for ip, count in ip_counts.most_common()) or "-"
    identifier_rows.append((latest.get("Date_dt") if pd.notna(latest.get("Date_dt")) else None, row))

identifier_rows_sorted = [r for _,r in sorted(identifier_rows, key=lambda x: (x[0] is not None, x[0] or datetime.datetime.min), reverse=True)]
if identifier_rows_sorted:
    identifier_df = pd.DataFrame(identifier_rows_sorted)
    display_cols = ["Domain","From","Subject",identifier_column_name,"Total (IP counts)","Time (IST)", "IP breakdown"] + [e.split('@')[0] for e in valid_emails] + ["is_new"]
    identifier_df = identifier_df.rename(columns={"Identifier": identifier_column_name})
    identifier_df = apply_default_index(identifier_df.reindex(columns=display_cols, fill_value="-"))
    st.dataframe(identifier_df.style.apply(highlight_new_rows, axis=1), hide_index=False, column_config={"is_new": None}, use_container_width=True)
else:
    st.info(f"No identifiers that meet the threshold of {required_accounts_count} accounts with all auths passing.")

st.markdown("---")

# ---------- Raw per-account messages ----------
with st.expander("Show Individual Raw Messages"):
    for em in valid_emails:
        mailbox = st.session_state.mailbox_data[em]
        df_to_show = mailbox['df'].copy()
        st.markdown(f"**{em}** — Stored: {len(df_to_show)}")
        if not df_to_show.empty:
            df_to_show['UID_int'] = pd.to_numeric(df_to_show['UID'], errors='coerce')
            sorted_show = df_to_show.sort_values(by=["is_new","Date_dt","UID_int"], ascending=[False,False,False])
            st.dataframe(apply_default_index(sorted_show.drop(columns=['UID_int'])), hide_index=False, use_container_width=True)

st.markdown('---')
st.subheader('Authentication not passing')
failed_frames = []
for em in valid_emails:
    df_acc = st.session_state.mailbox_data[em]['df']
    if df_acc.empty:
        continue
    passing = df_acc[['SPF', 'DKIM', 'DMARC']].fillna('').astype(str).apply(lambda col: col.str.lower().eq('pass')).all(axis=1)
    failed = df_acc.loc[~passing].copy()
    if not failed.empty:
        failed.insert(0, 'Account', em)
        failed_frames.append(failed)
if failed_frames:
    failed_df = pd.concat(failed_frames, ignore_index=True).sort_values('Date_dt', ascending=False, na_position='last')
    failed_cols = ['Account', 'Domain', 'From', 'Subject', 'Blast/Sub ID', 'Date', 'IP', 'SPF', 'DKIM', 'DMARC']
    st.dataframe(apply_default_index(failed_df[failed_cols]), hide_index=False, use_container_width=True)
else:
    st.info('No messages with non-passing authentication found.')
