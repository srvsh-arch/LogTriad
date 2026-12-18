from datetime import datetime, date
import sys, re, os

class LogEvent:
    def __init__(
        self,
        date: datetime,
        user: str,
        IP: str,
        proc_id: str,
        message: str,
        status: str,
        port: int
    ):
        self.date = date
        self.user = user
        self.IP = IP
        self.proc_id = proc_id
        self.message = message
        self.status = status
        self.port = port
SSH_PATTERNS = {

    # ==========================================
    # SUCCESSFUL AUTHENTICATION
    # ==========================================
    "SUCCESS": [
        re.compile(
            r"^Accepted password for (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^Accepted publickey for (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^Accepted keyboard-interactive(?:/pam)? for "
            r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
    ],

    # ==========================================
    # FAILED AUTHENTICATION
    # ==========================================
    "FAILURE": [
        re.compile(
            r"^Failed password for (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^Failed password for invalid user (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^Failed publickey for (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^pam_unix\(sshd:auth\): authentication failure;.*?"
            r"rhost=(?P<ip>\S+)",
            re.I
        ),
    ],

    # ==========================================
    # INVALID USERS
    # ==========================================
    "INVALID_USER": [
        re.compile(
            r"^Invalid user (?P<user>\S+) from "
            r"(?P<ip>\S+)",
            re.I
        ),
        re.compile(
            r"^input_userauth_request: invalid user (?P<user>\S+)",
            re.I
        ),
    ],

    # ==========================================
    # PARTIAL AUTHENTICATION
    # ==========================================
    "PARTIAL": [
        re.compile(
            r"^Partial\s+success",
            re.I
        ),
    ],

    # ==========================================
    # DNS WARNINGS
    # ==========================================
    "DNS_WARNING": [
        re.compile(
            r"^reverse mapping checking getaddrinfo for ",
            re.I
        ),
    ],

    # ==========================================
    # CONNECTION EVENTS
    # ==========================================
    "CONNECTION": [
        re.compile(
            r"^Connection from (?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^Connection closed by (?P<ip>\S+)",
            re.I
        ),
        re.compile(
            r"^Disconnected from (?P<ip>\S+)",
            re.I
        ),
        re.compile(
            r"^Received disconnect from (?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
    ],

    # ==========================================
    # PROTOCOL ERRORS
    # ==========================================
    "PROTOCOL_ERROR": [
        re.compile(
            r"^Unable to negotiate with (?P<ip>\S+) port (?P<port>\d+)",
            re.I
        ),
        re.compile(
            r"^error: kex_exchange_identification:",
            re.I
        ),
    ],
}

def classify_event(message: str) -> (str,str,int,int):
    message = message.strip()
    for status , patterns in SSH_PATTERNS.items():
        for pattern in patterns:
            
            match = pattern.search(message)

            if match:
                return (
                    status,
                    match.groupdict().get("user"),
                    match.groupdict().get("port"),
                    match.groupdict().get("ip")
                )
    return (None,None,None,None)

if len(sys.argv) > 2:
    print("Only provide the file name as the parameter")
    sys.exit(1)
elif len(sys.argv) <= 1:
    print("No arguements passed")
    sys.exit(1)
else:
    meta = os.stat(sys.argv[1])
    

DATE_STATE = {
"year": 2025,
"prev_month": None

}
    

def parse_entry(entry: str) -> LogEvent:
    date_pattern = r"[A-Z][a-z]{2}\s\d{2}\s\d{2}:\d{2}:\d{2}"
    ip_pattern = r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"
    header_pattern = r"sshd(?:\[\d+\])?:"
    header_parsed = re.search(header_pattern, entry)
    if header_parsed.group():
        header = entry[: header_parsed.end() - 1]
        message = entry[header_parsed.end() :]
        ip = 0
        ip_parsed = re.search(ip_pattern, message)
        status,user,port,ip = classify_event(message)
       

        header_chunks = header.split()
        log_date = re.search(date_pattern, header)
        # Dec 10 06:55:46 -> log_date.group()
        if log_date.group():
            parsed = datetime.strptime(log_date.group(), "%b %d %H:%M:%S")
            if DATE_STATE["prev_month"] is not None:
                if DATE_STATE["prev_month"] == 12 and parsed.month == 1:
                    DATE_STATE["year"] += 1

            logDate = parsed.replace(year=cur_year)
            prev_month = parsed.month
        # user = identify_user(message)
        proc = header_chunks[4][5:-1]
        event = LogEvent(date=logDate, user=user, IP=ip, proc_id=proc, message=message.strip(),status=status,port = port)
        return event

with open(sys.argv[1], "r", encoding="utf-8") as file:

    content = file.readlines()
    c = 0 
    for line in content[:10]:
        c+=1
        if not line.strip():
            continue 
        event = parse_entry(line)

        print(
            f"""
            Date    : {event.date}
            User    : {event.user}
            IP      : {event.IP}
            Proc ID : {event.proc_id}
            Message : {event.message}
            status : {event.status}
            port:{event.port}
            ----------------------------------------
            """
        )