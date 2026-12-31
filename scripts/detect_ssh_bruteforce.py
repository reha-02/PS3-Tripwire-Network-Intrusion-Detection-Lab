import re
import sys
from datetime import datetime, timedelta
from collections import defaultdict, deque

log_file = sys.argv[1] if len(sys.argv) > 1 else "/var/log/auth.log"
threshold = 5
window = timedelta(seconds=60)

pattern = re.compile(
    r'^(\S+).*Failed password for .* from (\d+\.\d+\.\d+\.\d+)'
)

events = defaultdict(deque)

with open(log_file, errors="ignore") as f:
    for line in f:
        match = pattern.search(line)
        if not match:
            continue

        timestamp = datetime.fromisoformat(match.group(1))
        source = match.group(2)
        queue = events[source]

        queue.append(timestamp)

        while queue and timestamp - queue[0] > window:
            queue.popleft()

        if len(queue) == threshold:
            print(
                f"ALERT: Possible SSH brute force from {source} "
                f"({len(queue)} failed logins within 60 seconds)"
            )

if not events:
    print("No failed SSH login events found.")
