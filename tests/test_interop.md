# Interoperability checklist (manual)

The unit tests in `test_state_machine.py` only exercise this
project's own client against this project's own server, which proves
nothing about whether the server is *actually* a valid FTP server.
Run this checklist once per milestone (NFR-5) using real tools
against the Dockerized server.

```
make lab-up
docker exec -it ftp_client bash
```

Inside `ftp_client`:

```bash
# lftp, passive mode (default)
lftp -u alice,lab-secret-1 172.28.0.10:2121 -e "ls; get greeting.txt; bye"

# lftp, forced active mode
lftp -u alice,lab-secret-1 172.28.0.10:2121 -e "set ftp:passive-mode no; ls; bye"

# curl
curl -u alice:lab-secret-1 ftp://172.28.0.10:2121/ -l
curl -u alice:lab-secret-1 ftp://172.28.0.10:2121/greeting.txt -o out.txt

# classic ftp(1) client, interactive
ftp 172.28.0.10 2121
```

```python
# Python's own ftplib, from a one-off script or REPL
from ftplib import FTP
ftp = FTP()
ftp.connect("172.28.0.10", 2121)
ftp.login("alice", "lab-secret-1")
print(ftp.nlst())
with open("out.txt", "wb") as f:
    ftp.retrbinary("RETR greeting.txt", f.write)
ftp.quit()
```

## Pass criteria (NFR-5)

- [ ] lftp passive mode: login, `ls`, `get` all succeed
- [ ] lftp active mode: same, with `ftp:passive-mode no`
- [ ] curl: directory listing and file download both succeed
- [ ] classic `ftp` client: interactive session works without manual
      workarounds
- [ ] `ftplib`: login, `nlst`, `retrbinary` all succeed

Record any tool-specific quirk you hit (e.g. a client that sends an
extra command this server doesn't implement) in `docs/` -- that's
useful MVP-review material even if you don't fix it immediately.
