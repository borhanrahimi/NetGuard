# Case Study: NetGuard

## The problem

Home and small-office networks keep growing: laptops, phones, smart TVs, cameras, IoT devices. Most owners cannot answer basic questions:

- What devices are on my network right now?
- Has an unknown device joined?
- Is any device exposing a risky service, such as Telnet or an open database?

Enterprise tools answer these questions but are complex and expensive. NetGuard aims to answer them with a lightweight tool anyone can run.

## Goals

1. Discover devices on a local network.
2. Establish a baseline of what is "normal".
3. Detect and alert on changes: new devices, newly opened ports, risky services.
4. Present the results clearly in the terminal and in a web dashboard.

## My role

Solo project: design, implementation, testing, and documentation.

## Approach

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design. In short:

- A modular Python package where scanners return structured data instead of printing.
- SQLite stores scan history so scans can be compared over time.
- A change detector compares each scan against the baseline and rates findings by severity.

## Challenges & what I learned

### Phase 1: Solid foundation

- **Closed vs. filtered ports.** A *closed* port answers with a TCP reset, which Python reports as `ConnectionRefusedError`. A *filtered* port gives no answer at all because a firewall drops the packet, so the connection times out. Catching these two cases separately turns one "not open" result into two useful ones.
- **Concurrency for network I/O.** A port check spends nearly all its time waiting for the network, so threads help a lot despite Python's GIL. A `ThreadPoolExecutor` with `pool.map` keeps results in port order, and the `--workers` limit stops the scan from opening thousands of connections at once.
- **Testing network code without the network.** Tests open a real listening socket on `127.0.0.1` (port 0 lets the OS choose a free port) to check the *open* case, and use `monkeypatch` to fake timeouts for the *filtered* case. The suite needs no internet and runs in well under a second.
- **Validating input at the edge.** Port specs are parsed by a pure function (`parse_ports`) and plugged into argparse as a `type`, so bad input such as `--ports 70000` becomes a clean usage error instead of a stack trace.

### Phase 2: Device discovery

- **Discovery without root.** Sending raw ARP packets needs root. Instead, NetGuard pings every address at once, which makes the OS do the ARP lookups itself, and then reads the OS's ARP cache. That finds devices that ignore ping too, as long as they answer ARP. The same parser handles the macOS, Linux (`/proc/net/arp`), and Windows table formats.
- **Identity is the MAC, not the IP.** DHCP hands out new IPs, so devices are keyed by MAC address in SQLite, and an upsert keeps `first_seen` while updating the IP and `last_seen`.
- **Randomized MACs.** On my home network, 6 of 18 devices (iPhones, iPads, Macs) use private Wi-Fi addresses, which have no manufacturer. These are detected from the "locally administered" bit in the first byte and labeled instead of shown as unknown. They are usually stable per network, but a device that rotates its address will show up as a new device, which Phase 3 has to account for.
- **Saving atomically.** Each scan is written in one transaction, so a failure never leaves a half-saved scan.

### Phase 3: Change detection

- **Comparing only what was compared.** A naive diff would report every port as "opened" the first time a user scans more ports than the baseline did. Each scan and baseline entry stores the ports it actually checked, and the detector compares only their intersection.
- **Keeping the logic pure.** `detector.compare` takes plain dataclasses and returns alerts; it never touches the network or the database. That made it easy to unit-test each rule (new device, offline, port opened/closed, risky service, ordering) in isolation.
- **Schema migrations.** Phase 3 needed new tables in a database people already had. Migrations are a numbered list tracked with `PRAGMA user_version`, each applied inside `BEGIN … COMMIT`, and a test builds a real version-1 database and upgrades it.
- **Severity is about urgency.** A risky service that *just appeared* is critical, because something changed. An already-known one keeps its rule's severity so it is not forgotten, and routine changes (a phone leaving) are only info.
- **It found something real.** The first check of my own network flagged MySQL listening on port 3306 on my laptop, reachable from every device on the Wi-Fi.

### Phase 4: Continuous monitoring

- **Alert fatigue.** Re-sending every alert on every check would make people mute the tool within a day. `watch` keys each alert by what it is about (kind, device, port) and only notifies about ones that are new since the previous check. In a real run, the second check found the same 10 alerts and sent nothing.
- **Network data is untrusted input.** Hostnames come from DNS answers on the network, so anyone on the Wi-Fi can choose theirs. Two places would have been injectable: building an AppleScript string for the macOS notification, and writing CSV cells that Excel treats as formulas. The fix was to pass text as `osascript` arguments and neutralize cells starting with `=`, `+`, `-`, `@`.
- **Laptops move.** Checking a coffee-shop network against the home baseline would report every home device as gone and every stranger as new. The baseline remembers its network, and a check on a different one only looks for risky services.
- **Failing safely in a loop.** A long-running watcher must survive a dropped Wi-Fi connection or a failed webhook. Errors are reported and the next check still runs; bad settings (like email without an SMTP host) fail before the first scan.
- **Sleeping devices.** A real 9-hour gap showed that phones asleep during the baseline check later appear as "new". The `--merge` option and the docs now point users to it.

### Phase 5: Dashboard

- **Tests passed, the real server crashed.** Every API test was green, but the first real `netguard serve` failed on every request: FastAPI opened the SQLite connection in one worker thread and ran the endpoint in another, which SQLite rejects by default. Running the actual server and firing 30 parallel requests caught it; the fix (`check_same_thread=False` for per-request connections) now has a regression test.
- **Read-only on purpose.** An API that can change the baseline needs a login and CSRF protection, because any website can send requests to `localhost`. Keeping the first version read-only, and binding to `127.0.0.1` by default, kept the attack surface small.
- **One source of truth for risk.** The API attaches each port's service and risk level, so the dashboard colors risky ports without its own copy of the rules.
- **Looking at it, not just testing it.** Headless-Chrome screenshots of the real dashboard showed problems no test would: a vendor name printed twice, wrapping times, and alerts from one scan listed least severe first. Fixing the last one also improved the CLI's `alerts` order.

### Phase 6: Production polish

- **The newest tool wasn't supported yet.** The plan was ESLint for the dashboard, but the dashboard uses TypeScript 7, the Go rewrite of the compiler, which no longer has the JavaScript API that typescript-eslint is built on. Rather than pin an older TypeScript only for the linter, I switched to oxlint, which parses TypeScript itself. Its first run found two real problems: a tab bar that was a `<nav>` overridden with `role="tablist"`, and an effect pattern worth a comment explaining why it is safe.
- **Coverage shows what was never run.** Python coverage started at 95%, and the lowest file was `netguard serve` at 46%: none of its code ran in any test. Three tests now cover the default localhost binding, the warning when it listens on the network, and the message when the web extras are missing. CI fails if total coverage drops under 90%.
- **Screenshots of a public repo must not show a real network.** Screenshots of my own dashboard would publish my devices' MAC addresses and hostnames. `scripts/demo_data.py` builds a made-up network instead, and saves its history through the real detector and storage code, so the screenshots show exactly what NetGuard produces. It also lets anyone try the dashboard before scanning.
- **A container is not on your LAN.** Docker gives containers their own private network, where a ping sweep finds nothing. On Linux `--network host` fixes that; on macOS and Windows, Docker runs in a VM that can't see the LAN at all. The README says so plainly instead of shipping an image that silently finds zero devices. The image is built in two stages so Node never reaches the final image, and it runs as a normal user.
- **Testing what CI will run.** Docker isn't installed on my laptop, so before pushing I installed the package the way the image does (non-editable, into a fresh environment) and ran the same smoke test CI runs. The real image build runs in CI on every push.

### Phase 7: Smarter alerts

- **Detecting an attack with data I already had.** ARP spoofing is usually caught by sniffing packets, which needs root. But the ARP cache that discovery reads after every sweep already shows the attack's traces: the router's IP pointing at an unfamiliar MAC, or one MAC claiming the router's IP as well as its own. Detection needed only the router's address from the OS routing table, parsed for macOS, Linux, and Windows and tested against saved command output.
- **Thinking about false positives first.** Wi-Fi range extenders answer for every device behind them with their own MAC, which looks exactly like spoofing. So a shared MAC is only critical when it involves the router, and the warning names the harmless explanation. Running a real check on my own 15-device network raised no false spoofing alerts.
- **"Never seen at 3 AM" is meaningless if you never looked at 3 AM.** The obvious version of the unusual-time rule would flag every device at night if NetGuard only runs in the daytime. The rule compares only with checks that actually ran around that hour, on at least 3 different days, and ignores devices seen fewer than 5 times (those are already "new devices"). A test also covers one night of `watch`, which gives many checks at 3 AM but only one day of evidence.
- **Accepting something means saying what is accepted.** An alert row belongs to one scan, so accepting "alert #12" can't mean much by itself. `accept` turns the alert into a scope (this device + this port, a shared MAC, or unusual times) that keeps covering future checks. Some alerts deliberately can't be accepted: a new device belongs in the baseline, and a changed router MAC is too dangerous to silence.
- **Tests that ran on my real network by accident.** After adding router detection, every `check` test still passed. That was only because they were calling the real `route` command on my Mac, whose router happens to be 192.168.1.1, the same as the test network's. On CI's Linux machines the answer would differ. The test fixture now fakes the router address too.

### Phase 8: Better device identity

- **Writing an mDNS client instead of adding a dependency.** The CLI has no dependencies, so I wrote a small DNS-SD client on the standard library: build PTR queries, parse responses including name compression, and group PTR/SRV/TXT/A records by device. Sending from an ordinary port makes devices reply by unicast, so it never fights the OS for port 5353. The parser treats every packet as hostile: truncated records, pointer loops, and control characters in names are all tested.
- **Real data changed the design twice.** The first run on my network named my iPhone `B323B40F-E58A-…` and my PS5 `SpZc-0F953B`, IDs that services use as instance names. Names now only come from services where people choose them. The second surprise was bigger: my router names devices `iphone-761.lan` and `iphone-2432.lan`, a different number per MAC address, so router hostnames change exactly when a private MAC rotates. The device's own mDNS name (`Borhans-iPhone.local`) doesn't, so that is now preferred and used for matching.
- **Two features that could undo each other.** Per-network baselines need to tell networks apart, and the obvious key, the router's MAC, is exactly what ARP spoofing changes. Keying on it would turn an attack at home into "a new network, no baseline" and silence Phase 7's alarm. The fix: when the router's MAC differs, the network still counts as home if its known devices are there. Tests cover both scenarios: a friend's network on the same 192.168.1.0/24 gets its own baseline, and a spoofed router at home is still compared with the home baseline.
- **Convenience vs. trust.** Recognizing a phone by hostname after its MAC rotates removes false "new device" alerts, but hostnames are chosen by whoever is on the network. So matching only happens when both MACs are randomized, the old one is gone, and the name is unique on both sides, and it is still reported as an info alert, never silently.
- **Migrating real data.** Version 4 of the schema had to change the baseline's primary key, which SQLite can't do in place, so the migration rebuilds the tables and copies the data across. Before shipping it I ran it on a copy of my real database: 18 devices and 6 ports kept, all 8 scans linked to the new network, and SQLite's foreign-key and integrity checks clean.

### Topics for later phases

- Using MAC-rotation matching for devices that don't announce an mDNS name

## Results

- **Scan speed (Phase 1):** 1,024 ports on localhost took 1.61s with one worker and 0.38s with 100 workers, about 4× faster. The gain is far larger on real networks, where filtered ports each wait for the full timeout: 1,000 filtered ports at 0.5s would take over 8 minutes one at a time and about 5 seconds with 100 workers.
- **Device discovery (Phase 2):** a full /24 sweep of my home network found 18 devices in about 8.5s, with vendors for every device that uses a real MAC.
- **Network check (Phase 3):** 18 devices × 27 ports checked and compared with the baseline in about 11s.
- **Monitoring (Phase 4):** a real `watch` run notified the desktop and a webhook once, then stayed quiet on the next check with the same alerts.
- **Dashboard (Phase 5):** device list, alert timeline, and scan history for 22 real devices, refreshing every 30 seconds.
- **Smarter alerts (Phase 7):** on my real network, accepting my laptop's MySQL alert turned the next check into "All clear", with "1 accepted alert not shown"; the router check raised nothing on a healthy network.
- **Device identity (Phase 8):** mDNS found names or types for 5 of my 19 devices in 3 seconds, running alongside the ping sweep so checks take no longer; my home network was recognized from its known devices after the upgrade, then by its router's MAC once the baseline was saved.
- **Tests:** 300 Python tests with `pytest` (none touch the real network or send real notifications) and 21 dashboard tests with Vitest and Testing Library.
- **Coverage:** 96% of Python statements and branches; 97% of dashboard lines.
- **Quality gates (Phase 6):** every push runs lint, format checks, and tests on Python 3.10 – 3.13, lints (oxlint), formats (Prettier), tests and builds the dashboard, and builds the Docker image and calls its API.

![NetGuard dashboard: device list](images/dashboard-devices.png)

## What's next

See [ROADMAP.md](ROADMAP.md).
