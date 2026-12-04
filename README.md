# DNS Tunneling — Client & Server (Project 2)

**Course:** RPI Network Security
**Group Members:** Raagav, James, Jake, Ben

Two C programs that communicate **covertly over DNS traffic only**. The
**client** hides a message inside a DNS *query name* using Base64; the
**server** decodes it and hides its reply inside the four octets of one or
more IPv4 **A** records (each reply character becomes one octet of an IP
address). To anyone watching the wire, the exchange looks like ordinary DNS
lookups for `*.apple.com`.

Four messages are exchanged:

| # | Direction        | Message        | Carried as                                                      |
|---|------------------|----------------|-----------------------------------------------------------------|
| 1 | client → server  | `hi`           | query `aGk=.apple.com`                                           |
| 2 | server → client  | `hey!`         | A record `104.101.121.33`                                       |
| 3 | client → server  | `hello`        | query `aGVsbG8=.apple.com`                                       |
| 4 | server → client  | `hello client` | A records `104.101.108.108`, `111.32.99.108`, `105.101.110.116` |

---

## Files

| File                 | Description                                                                   |
|----------------------|-------------------------------------------------------------------------------|
| `server.c`           | UDP DNS server; listens on port 53, decodes the query, replies with A records |
| `client.c`           | DNS client; sends the two covert queries and prints the decoded replies       |
| `Makefile`           | Builds both programs with `-Wall -Wextra`                                      |
| `README.md`          | This file                                                                     |
| `wireshark.png`      | Wireshark screenshot of the 4 captured DNS messages (no malformed packets)     |
| `dns_tunneling.pcap` | The packet capture shown in the screenshot (open it in Wireshark to inspect)   |

---

## Compiling

Using the Makefile:

```bash
make
```

Or compile manually:

```bash
gcc -Wall -Wextra -o server server.c
gcc -Wall -Wextra -o client client.c
```

Both compile with **no warnings and no errors**.

---

## Running

The server binds to UDP port **53** (a privileged port), so it must be run with
`sudo`. It binds the loopback address `127.0.0.1`, which is all that is needed
when the client, server, and `dig` all run on the same VM. Open two terminals.

**Terminal 1 — start the server:**

```bash
sudo ./server
```

**Terminal 2 — run the client:**

```bash
./client
```

> If the VM runs a local stub resolver (e.g. `systemd-resolved`) that already
> holds port 53, stop it first with `sudo systemctl stop systemd-resolved`,
> then start the server. (This is not needed on the standard course VM.)

---

## Terminal Output

Captured from a real run on Ubuntu 20.04 (gcc 9.4.0).

### Server

```
$ sudo ./server
DNS server listening on port 53...
Encoded Query Name: aGk=
Decoded Data: hi
DNS response sent with message "hey!" encoded in A records.
Encoded Query Name: aGVsbG8=
Decoded Data: hello
DNS response sent with message "hello client" encoded in A records.
```

### Client

```
$ ./client
Message to send: hi
Encoded data to send: aGk=
Decoded message from server: hey!
Message to send: hello
Encoded data to send: aGVsbG8=
Decoded message from server: hello client
```

---

## `dig` Test

With the server running, run the two `dig` commands in a row. Both return
`status: NOERROR` with the correct A records and **no** malformed-response
errors.

> Note: the query `id`, `WHEN` timestamp, `Query time`, `SERVER` line format,
> and `MSG SIZE` values vary with each run, machine, and `dig` version — the
> **ANSWER SECTION** is the part that matters.

```
$ dig @localhost aGk=.apple.com

; <<>> DiG 9.18.30-0ubuntu0.20.04.2-Ubuntu <<>> @localhost aGk=.apple.com
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 41789
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;aGk=.apple.com.			IN	A

;; ANSWER SECTION:
aGk=.apple.com.		60	IN	A	104.101.121.33

;; Query time: 0 msec
;; SERVER: 127.0.0.1#53(localhost) (UDP)
;; WHEN: Tue Dec 01 18:35:47 EST 2026
;; MSG SIZE  rcvd: 48
```

```
$ dig @localhost aGVsbG8=.apple.com

; <<>> DiG 9.18.30-0ubuntu0.20.04.2-Ubuntu <<>> @localhost aGVsbG8=.apple.com
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 13909
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;aGVsbG8=.apple.com.		IN	A

;; ANSWER SECTION:
aGVsbG8=.apple.com.	60	IN	A	104.101.108.108
aGVsbG8=.apple.com.	60	IN	A	111.32.99.108
aGVsbG8=.apple.com.	60	IN	A	105.101.110.116

;; Query time: 0 msec
;; SERVER: 127.0.0.1#53(localhost) (UDP)
;; WHEN: Tue Dec 01 18:35:47 EST 2026
;; MSG SIZE  rcvd: 84
```

Decoding the second answer section confirms the hidden message:

| A record          | ASCII decimal        | Text   |
|-------------------|----------------------|--------|
| `104.101.108.108` | 104, 101, 108, 108   | `hell` |
| `111.32.99.108`   | 111, 32, 99, 108     | `o cl` |
| `105.101.110.116` | 105, 101, 110, 116   | `ient` |

→ **`hello client`**

---

## Wireshark Capture

Capture on the loopback interface (`lo`) with the display filter
`udp.port == 53`, then run the server and client. Exactly **4 DNS messages**
appear, and Wireshark reports **no malformed packets** (see `wireshark.png`):

| # | Packet                                                                   |
|---|--------------------------------------------------------------------------|
| 1 | Standard query `A aGk=.apple.com`                            (client → server) |
| 2 | Standard query response `A 104.101.121.33`                  (server → client) |
| 3 | Standard query `A aGVsbG8=.apple.com`                       (client → server) |
| 4 | Standard query response `A 104.101.108.108` + 2 more A records (server → client) |

The status bar shows **`Packets: 4 · Displayed: 4 (100.0%)`**, and each frame
dissects cleanly as Ethernet / IPv4 / UDP / DNS.

---

## How It Works

### Client → Server (Base64 in the query name)

The client Base64-encodes the message and places it in the **first label** of
the query name, e.g. `hello` → `aGVsbG8=` → query `aGVsbG8=.apple.com`. The
query is a standard, well-formed DNS packet:

```
Header:   ID | flags(RD=1) | QDCOUNT=1 | ANCOUNT=0 | NSCOUNT=0 | ARCOUNT=0
Question: <len>aGVsbG8= <len>apple <len>com 0x00 | QTYPE=A(1) | QCLASS=IN(1)
```

### Server parsing & decoding

The server reads the first label after the 12-byte header, Base64-decodes it to
recover the message, and maps it to a reply (`hi` → `hey!`,
`hello` → `hello client`).

### Server → Client (message inside A records)

The server encodes the reply **four characters at a time**, using each
character's ASCII code as one octet of an IPv4 address (`hell` →
`104.101.108.108`). It builds a standard DNS response:

```
Header:   same ID | flags(QR=1,RD,RA) | QDCOUNT=1 | ANCOUNT=N | 0 | 0
Question: echoed from the query
Answers:  for each 4 chars ->
          NAME=0xC00C (pointer to the question name) | TYPE=A | CLASS=IN
          TTL=60 | RDLENGTH=4 | RDATA = 4 ASCII octets
```

Using a compression pointer (`0xC00C`) for each answer name keeps the packet
compact and standards-compliant, which is why Wireshark sees no malformed data.

### Client parsing

The client walks the answer records, reads the 4 RDATA octets of each A record,
turns them back into characters, concatenates them in order, and prints the
recovered message.
