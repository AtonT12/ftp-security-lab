# E1 — Control-channel plaintext sniffing

Design root: RFC 959 specifies no transport-layer protection. USER,
PASS, and all file content travel in cleartext.

## Run

```
make exp-e1          # starts tcpdump in the tap sidecar
# in another shell, drive a login + transfer:
docker exec -it ftp_client python -m client.ftp_client 172.28.0.10 2121
ftp> login alice lab-secret-1
ftp> ls
ftp> get somefile.txt out.txt
ftp> quit
# then Ctrl+C the tcpdump in the first shell
```

## Analyze

```bash
tshark -r results/e1_capture.pcap -Y ftp -T fields \
  -e frame.time -e ip.src -e ip.dst -e ftp.request.command -e ftp.request.arg

# Follow a TCP stream to see the raw USER/PASS exchange:
tshark -r results/e1_capture.pcap -q -z follow,tcp,ascii,0
```

Record in the report:
- the exact credentials recovered from the pcap
- whether file content (LIST output, RETR/STOR payload) was also
  recoverable
- re-run the same steps against the v2 server (`FTP_POLICY=v2`) once
  I3 (TLS) is implemented, and note what changes in the capture
