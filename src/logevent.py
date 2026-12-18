from datetime import datetime, date
import sys, re, os


class LogEvent:
    def __init__(
        self,
        date: datetime.datetime,
        user: str,
        IP: str,
        proc_id: str,
        message: str,
    ):
        self.date = date
        self.user = user
        self.IP = IP
        self.proc_id = proc_id
        self.message = message


if len(sys.argv) > 2:
    print("Only provide the file name as the parameter")
    sys.exit(1)
elif len(sys.argv) <= 1:
    print("No arguements passed")
    sys.exit(1)
else:
    meta = os.stat(sys.argv[1])


def parseEntry(entry: str) -> LogEvent:
    start_year = 2025
    cur_year = start_year
    prev_month = None
    date_pattern = r"[A-Z][a-z]{2}\s\d{2}\s\d{2}:\d{2}:\d{2}"
    header_pattern = r"sshd(?:\[\d+\])?:"
    ip_pattern = r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"
    header_parsed = re.search(header_pattern, entry)
    header = entry[: header_parsed.end() - 1]
    message = entry[header_parsed.end() :]
    ip = 0
    ip_parsed = re.search(ip_pattern, message)
    if ip_parsed:
        ip = ip_parsed.group()
    else:
        ip = None

    header_chunks = header.split()
    log_date = re.search(date_pattern, header)
    # Dec 10 06:55:46 -> log_date.group()
    if log_date.group():
        parsed = datetime.strptime(log_date.group(), "%b %d %I:%M:%S")
        if prev_month is not None:
            if prev_month == 12 and parsed.month == 1:
                cur_year += 1

        logDate = parsed.replace(year=cur_year)
        prev_month = parsed.month
    user = header_chunks[3]
    proc = header_chunks[4]
    event = LogEvent(date=logDate, user=user, IP=ip, proc_id=proc, message=message)
    return event

with open(sys.argv[1], "r", encoding="utf-8") as file:

    content = file.readlines()

    for line in content:
        event = parseEntry(line)

        print(
            f"""
            Date    : {event.date}
            User    : {event.user}
            IP      : {event.IP}
            Proc ID : {event.proc_id}
            Message : {event.message}
            ----------------------------------------
            """
        )