# Invented journals

Written by `systemd-journald` of systemd 249 in an unprivileged namespace (`bwrap` with its own users, processes, network, `/run` and `/var/log`), with an invented machine ID, host name and boot IDs bound over the real files. `logger --socket` wrote the entries. Nothing comes from a real log. `gzip -9n` packed them.

| File | Content |
|---|---|
| `old`, `new` | entries 1 to 30, rotation, entries 31 to 60 |
| `clockback1`, `clockback2` | boot `aaaa…` with the clock 20 minutes ahead (`clock_gettime` wrapped with `LD_PRELOAD`), then boot `bbbb…` with the right clock. journald starts a new sequence of numbers there |
| `hole1`, `hole2` | three files by rotation (`SIGUSR2`); the middle one, with 5 entries and the message about the rotation, was deleted |
| `damaged` | 12 entries 0.7 s apart; one byte in the header of the data object `MESSAGE=entry 6` is 0xff, so journalctl ends there with "Invalid field" or a similar error |
