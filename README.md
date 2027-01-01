# SQ5: Silent Night

> Part of the Advent of Cyber 2026 Sidequest writeup series by Spark.Cakes. Flags, credentials and instance identifiers are redacted.

**TryHackMe — Advent of Cyber 2026, Side Quest 5**

| | |
|---|---|
| **Category** | Digital forensics / reverse engineering |
| **Difficulty** | Hard |
| **Evidence** | Windows memory image (~5.5 GB) + packet capture (~17 MB) |
| **Tools** | Volatility 3, Ghidra, Wireshark/tshark, OpenSSL, Python, CyberChef |
| **Flags** | 1 / 1 captured, assembled from two halves (values redacted in this version) |
| **Final result** | Rogue DLL reversed, weak TLS session decrypted, sealed manifest opened |

> Instance-specific addresses, credentials, key material and flag values are
> redacted in this version. The techniques and the order of the chain are
> preserved so the solve can be reproduced on a fresh instance.

## Contents

- [At a glance](#at-a-glance)
- [Prologue — one quiet evening in Cypher Creek](#prologue--one-quiet-evening-in-cypher-creek)
- [1. Memory triage — the process that does not fit](#1-memory-triage--the-process-that-does-not-fit)
- [2. Two DLLs with the same name](#2-two-dlls-with-the-same-name)
- [3. Inside the rogue VERSION.dll](#3-inside-the-rogue-versiondll)
- [4. Rebuilding the depot token](#4-rebuilding-the-depot-token)
- [5. The capture — one connection too many](#5-the-capture--one-connection-too-many)
- [6. Factoring the depot server's key](#6-factoring-the-depot-servers-key)
- [7. Unsealing the manifest](#7-unsealing-the-manifest)
- [What did not work](#what-did-not-work)
- [Defensive takeaways](#defensive-takeaways)
- [Flag summary](#flag-summary)

## At a glance

| # | Flag | Where it lives | The step that got us there |
|---:|---|---|---|
| 1a | `THM{████████████████████████}` | Nowhere on disk — derived in memory | Hooked `VerQueryValueW` XORs a static table with the `DEPOT_SESSION` environment variable |
| 1b | `THM{████████████████████████}` | RC4-sealed blob in the decrypted TLS response | Fermat factorisation of a 1024-bit RSA key → session decrypted → RC4 keyed with the rebuilt token |

The chain in one line:

> memory image → odd process in `AppData` → side-loaded `VERSION.dll` →
> hooked version-info query → XOR table + environment variable → depot token
> (first half) → pcap SNI → RSA key exchange with a weak 1024-bit key →
> Fermat → decrypted manifest → RC4 with the token → second half.

## Prologue — one quiet evening in Cypher Creek

Clara's laptop ran a small depot utility that evening, and later that night
the machine phoned home to a server nobody in town could account for. No
ransom note, no smashed window — just a quiet process and a quiet connection.
Hence the name: the whole room is about hearing what happened on a night when
nothing seemed to happen at all.

Two artefacts carry the story. The memory image holds the program; the packet
capture holds the conversation. Neither half solves the room on its own, and
the flag itself is split the same way — one piece is computed by the malware,
the other is delivered over the wire, sealed with the first.

One practical note before starting: work on the analysis box, where the image
already lives and the Windows symbols are cached. Pulling 5.5 GB across a VPN
to analyse locally is a self-inflicted denial of service.

## 1. Memory triage — the process that does not fit

Start broad. List the processes and their command lines, then look for the one
entry that does not belong to Windows, the hypervisor, or the usual desktop
noise:

```text
cd <volatility3 folder>
set M=<path to>\memory.mem

python vol.py -q -f %M% windows.pslist
python vol.py -q -f %M% windows.cmdline
```

The outlier is a single-threaded console program started from Explorer,
running out of a per-user folder:

```text
PID     PPID    ImageFileName          CreateTime
<pid>   <ppid>  <depot-utility>.exe    2026-11-25 ... UTC

<pid>  "C:\Users\<user>\AppData\Local\CypherCreek\<depot-utility>\<depot-utility>.exe"
```

Anything executing from a user-writable `AppData` path earns a second look,
and the strings in this binary justify it: a depot server hostname, the
version-information APIs `GetFileVersionInfoW` and `VerQueryValueW`, and —
odd for a humble viewer — `VirtualAlloc` and `VirtualLock`. Something in this
process is protecting memory it does not want paged out or casually read.

## 2. Two DLLs with the same name

The next question is what the process actually loaded:

```text
python vol.py -q -f %M% windows.dlllist --pid <pid>
```

```text
<base>  VERSION.dll  C:\Users\<user>\AppData\Local\CypherCreek\<depot-utility>\VERSION.dll
        version.dll  C:\Windows\system32\version.dll
```

There it is. The utility imports `VERSION.dll` by name, Windows searches the
application's own directory first, and whoever dropped a file next to the
executable wins the load. The genuine library is present too — the impostor
proxies to it, so the program behaves normally while the extra code rides
along. A textbook DLL search-order hijack, and the duplicate module name is
the tell.

Dump the loaded images so the rogue copy can be taken apart offline:

```text
python vol.py -q -o out -f %M% windows.dlllist --pid <pid> --dump
```

## 3. Inside the rogue VERSION.dll

The dumped DLL is tiny — a single page of `.text` — and exports exactly the
three functions the utility imports. On first use it loads the real
`%SystemRoot%\system32\version.dll`, resolves the genuine exports, and locks
its own image in memory with `VirtualLock`, which explains that import.

Two of the three exports are honest pass-throughs. The third is where the
room hides. Reconstructed from Ghidra, the hooked `VerQueryValueW` behaves
like this:

```c
// VerQueryValueW hook, reconstructed
if (lstrcmpiW(lpSubBlock, L"\\StringFileInfo\\040904b0\\DepotToken") != 0)
    return real_VerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen);

char env[64];
int n = GetEnvironmentVariableA("DEPOT_SESSION", env, 64);
if (n < 1 || n > 63) return FALSE;

for (int i = 0; i < 23; i++)
    g_token[i] = env[i % n] ^ TABLE[i];   // 23-byte TABLE in .rdata

g_token[23] = 0;                           // g_token lives in .bss
*lplpBuffer = g_token; *puLen = 23; return TRUE;
```

Read that slowly, because it is the whole first half of the room. When the
utility asks for a version resource called `DepotToken`, it does not get
anything stored in a file. The hook fabricates the answer on the spot: it
takes a 23-byte constant table from `.rdata` and XORs it, byte by byte, with
the repeating value of the `DEPOT_SESSION` environment variable. The result
is a 23-byte token — and, as it turns out, the first half of the flag.

Every other query is forwarded untouched, which is why the utility never
noticed anything wrong.

## 4. Rebuilding the depot token

Grepping the memory image for the finished token gets you nowhere: by the
time the snapshot was taken, the copy in `.bss` had already been wiped. The
token has to be recomputed from its two ingredients.

Ingredient one is static. Follow the code reference to the table in the
dumped DLL and read the 23 bytes straight out of `.rdata`:

```bash
xxd -s <table_offset> -l 0x17 pid.<pid>.VERSION.dll.*.dmp
```

Ingredient two is the environment variable, and it survived — the process
environment block keeps it verbatim even though the derived token was erased:

```text
python vol.py -q -f %M% windows.envars --pid <pid> | findstr DEPOT
:: DEPOT_SESSION=<redacted>
```

With both halves in hand the token is a three-line job:

```python
env = b"<DEPOT_SESSION value>"
tab = bytes.fromhex("<23-byte table from .rdata>")
token = bytes(env[i % len(env)] ^ tab[i] for i in range(23))
print(token)   # first half of the flag
```

Keep hold of that token. It is not just loot — it is also a key, and the
second half of the room is locked with it.

## 5. The capture — one connection too many

The pcap covers a couple of minutes of ordinary Windows and browser chatter.
The fastest way to cut through it is to list where the TLS clients said they
were going — the Server Name Indication in each Client Hello:

```bash
tshark -r capture.pcapng -Y "tls.handshake.type==1" \
  -T fields -e ip.dst -e tls.handshake.extensions_server_name | sort -u
```

One entry does not belong with the rest: a `.thm` hostname on the local
network, contacted exactly once. That is the server Clara's laptop reached
out to, and the handshake it negotiated is the mistake that sinks it. There
is no ServerKeyExchange message, because the server picked a plain
`TLS_RSA_*` cipher suite — the session key is encrypted directly under the
certificate's RSA public key, with no ephemeral Diffie-Hellman anywhere in
sight.

Extract the certificate and look at what kind of key the "depot" is running:

```bash
tshark -r capture.pcapng -Y "frame.number==<certificate frame>" \
  -T fields -e tls.handshake.certificate | tr -d ':' | xxd -r -p > srv.der
openssl x509 -inform der -in srv.der -noout -subject -text | grep -E "Subject:|Public-Key"

# Subject: O=Cypher Creek Supply Depot, CN=<depot-server>.thm
# Public-Key: (1024 bit)
```

1024 bits. In 2026. That key was generated in a hurry by someone who had
never met a factoring algorithm — or, more likely, by a room designer who had.

## 6. Factoring the depot server's key

A small modulus alone is not quite enough; what makes this key fall over is
how it was made. When the two prime factors `p` and `q` sit close together,
Fermat's factorisation method walks straight to them: start just above the
square root of `n` and check whether `a² − n` is a perfect square. Here it
succeeds on essentially the first step:

```python
from math import isqrt

a = isqrt(n) + 1
while True:
    b2 = a * a - n
    b = isqrt(b2)
    if b * b == b2:
        p, q = a - b, a + b
        break
    a += 1

# rebuild the private key from p, q and e
# (cryptography: RSAPrivateNumbers) -> server.key
```

Because the session used RSA key exchange rather than ECDHE, that one
private key is all Wireshark needs to decrypt the recorded traffic after the
fact — no forward secrecy means no protection for yesterday's session.
Load `server.key` under **Preferences → RSA Keys**, or hand it to tshark:

```bash
tshark -r capture.pcapng -o 'uat:rsa_keys:"server.key",""' \
  -Y "tcp.stream==<stream> && tls.app_data" -x
```

The single request/response pair in the stream reads:

```http
GET /manifest/latest HTTP/1.1
Host: <depot-server>.thm
User-Agent: curl/7.83.1

HTTP/1.1 200 OK
Content-Type: application/json

{"depot": "Cypher Creek Supply Depot", "manifest": "2.3", "cipher": "rc4",
 "key": "depot token", "encoding": "hex", "sealed": "<redacted hex>"}
```

A manifest, sealed with RC4, hex-encoded, keyed with — in the server's own
words — the "depot token".

## 7. Unsealing the manifest

That phrase is a description, not a literal key. Typing the words
`depot token` into an RC4 box produces garbage; the actual key is the
23-byte value rebuilt from the DLL back in step 4. The two halves of the
room were designed to need each other: the memory image yields the key, the
capture yields the ciphertext, and neither is worth anything alone.

In CyberChef the recipe is **From Hex**, then **RC4** with the token as a
UTF-8 passphrase. Equivalently, in one line:

```text
RC4(key = token, data = unhex(sealed))   ->  second half of the flag
```

Join the token to the unsealed text and the flag is complete:

```text
THM{████████████████████████████████████████████████}
```

## What did not work

- **Grepping the image for the token.** The derived value in `.bss` was
  zeroed before capture; only its ingredients survived. The wipe was
  thorough about the product and careless about the recipe.
- **Using the literal string `depot token` as the RC4 key.** The manifest
  describes the key, it does not contain it. The key is the computed token
  from the hooked DLL.
- **Treating the TLS as unbreakable because it was "encrypted".** RSA key
  exchange plus a weak, badly generated 1024-bit key means the capture is
  only sealed until somebody factors one number.

## Defensive takeaways

- **Do not run applications from user-writable folders.** A utility living in
  `%LOCALAPPDATA%` that imports DLLs by bare name is one dropped file away
  from code execution in its own process. Install to protected paths, and
  opt into safe DLL search behaviour with `SetDefaultDllDirectories`.
- **Hunt duplicate module names.** Two `version.dll` modules in one process,
  one of them outside `system32`, is about as clean a detection as forensics
  offers — Volatility's `dlllist` shows it immediately, and Sysmon Event
  ID 7 (image loaded) catches it live.
- **Environment variables are not a secret store.** `DEPOT_SESSION` sat in
  the process environment block in clear text and survived into the memory
  image, long after the token derived from it had been wiped.
- **RSA key exchange has no forward secrecy.** A single weak or leaked
  server key decrypts every recorded session. Require ECDHE cipher suites,
  and generate keys of at least 2048 bits with a proper prime generator —
  primes that are not neighbours.
- **RC4 and short static XOR are obfuscation, not encryption.** Once the
  key schedule is understood, a "sealed" manifest is just plaintext wearing
  a costume.

## Flag summary

| # | Where | Flag |
|---:|---|---|
| 1 | Token from the hooked DLL + unsealed RC4 manifest | `THM{████████████████████████████████████████████████}` |

Flag value omitted to keep this write-up spoiler-light.

---

## Series navigation

[← SQ4](https://github.com/its-sparky/SQ4-AoC-2026-Hand-Me-Down_writeup) · [SQ6 →](https://github.com/its-sparky/SQ6-AoC-2026-The-Matryoshka_writeup)
