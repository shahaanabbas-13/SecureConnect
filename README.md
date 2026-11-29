# SecureConnect

SecureConnect is an educational, local-first secure messaging prototype built with Java 21. It pairs a two-user chat with a visual view of the cryptographic and network steps behind each message. The relay routes encrypted envelopes; Alice's and Bob's clients establish the end-to-end session, encrypt messages, verify them, and decrypt them locally.

The project is intended for Cryptography and Network Security (CNS) demonstrations, controlled localhost attack simulations, and reproducible experiments. It is not a production messenger or a formally verified protocol.

## Contents

- [What it demonstrates](#what-it-demonstrates)
- [Features](#features)
- [Architecture](#architecture)
- [Security model and limitations](#security-model-and-limitations)
- [Requirements](#requirements)
- [Clone and build](#clone-and-build)
- [One-time local setup](#one-time-local-setup)
- [Run the terminal chat](#run-the-terminal-chat)
- [Run the desktop chat](#run-the-desktop-chat)
- [Open the security dashboard](#open-the-security-dashboard)
- [Run the attack lab](#run-the-attack-lab)
- [Run security and performance evaluations](#run-security-and-performance-evaluations)
- [Command reference](#command-reference)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)

## What it demonstrates

Alice and Bob authenticate separate accounts, verify each other's Ed25519 identity keys, establish an authenticated ephemeral X25519 session, and derive message keys with HKDF-SHA-256. A sender encrypts each text message with AES-256-GCM before sending it over a TLS connection to the relay. The receiver checks the sequence and authentication tag before showing the plaintext.

The desktop UI presents the same Java client operations as the terminal client. It shows the conversation, expandable encrypted envelopes, crypto trace, network activity, key/session state, attack-lab output, and evaluation results. The separate security dashboard reads the local audit log.

## Features

- **Account authentication:** register and log in with passwords; the relay stores salted Argon2id password verifiers.
- **Identity authentication:** Ed25519 identity keys sign ephemeral X25519 key announcements; each client checks the peer key against a locally pinned public key.
- **End-to-end message protection:** AES-256-GCM encrypts and authenticates messages on the clients. Each message uses a fresh random 96-bit nonce and a 128-bit authentication tag.
- **Session keys:** X25519 shared secrets are processed with HKDF-SHA-256. A new message-key epoch is derived every 10 messages.
- **Replay checks:** per-session sequence validation rejects duplicate and out-of-order deliveries.
- **TLS transport:** TLS protects each client-to-relay connection. TLS does not replace end-to-end encryption.
- **Desktop chat:** Swing UI with a live two-user conversation and Crypto trace, Network, Keys & session, Attack lab, and Evaluation views.
- **Security dashboard:** local audit-event summaries, activity/severity visualizations, filtering, sorting, and event inspection.
- **Controlled attack lab:** localhost demonstrations for eavesdropping, tampering, replay, signed-key substitution, username masquerade, and a bounded connection burst.
- **Evaluation tools:** JUnit tests, message-layer attack trials, cryptography microbenchmarks, and TLS-relay end-to-end benchmarks that write CSV results.

## Architecture

```mermaid
flowchart LR
    A[ Alice client<br/>Ed25519 identity<br/>X25519 + HKDF<br/>AES-256-GCM ] -->|TLS: account auth + signed key share + ciphertext| R[ Local Java relay<br/>Argon2id account checks<br/>session/access control<br/>ciphertext routing + audit events ]
    R -->|TLS: signed key share + ciphertext| B[ Bob client<br/>Ed25519 identity<br/>X25519 + HKDF<br/>AES-256-GCM ]
    D[Desktop chat and local security dashboard] -. local views .-> A
    D -. local audit view .-> R
    X[Attack proxy<br/>localhost test only] -. controlled interception .-> R
```

### Message flow

1. A client opens TLS to the relay and registers or logs in. The authenticated account is bound to that TLS connection.
2. Alice and Bob exchange ephemeral X25519 public keys with signed identity/session information. Each verifies the Ed25519 signature against the other user's pinned identity key.
3. The clients calculate a shared secret with X25519 and derive a session root with HKDF-SHA-256.
4. For each message, the sender derives the appropriate message-key epoch, creates a fresh nonce, and encrypts locally with AES-256-GCM. Routing and sequence metadata are authenticated as associated data.
5. The relay routes the opaque encrypted envelope to the recipient. It does not receive the plaintext or end-to-end session key.
6. The recipient validates the sequence and key epoch, verifies the GCM tag, and decrypts locally. Plaintext is displayed only after successful verification.

The current system has one relay and two clients. It is a simplified protocol for learning and demonstration; see [docs/architecture.md](docs/architecture.md) for trust boundaries and implementation notes.

## Security model and limitations

- This prototype should be run on `localhost` with test accounts and non-sensitive messages. The relay binds to loopback by default; do not expose it to a network.
- Verify public identity fingerprints out of band. A public key obtained from an untrusted relay without fingerprint verification is not a trusted identity.
- Identity private-key files under `keys\` are Base64-encoded and **not encrypted at rest**. TLS private-key material is held in a local PKCS#12 keystore. Protect both.
- Account records contain Argon2id verifiers, not plaintext passwords, but the local account file is not encrypted at rest.
- Login throttling and active-session state are in memory. Login throttling resets when the relay restarts; active sessions are connection-bound and expire after 30 minutes total or 10 minutes idle.
- Sequence/replay state is local to a live messaging session and resets for a new session. Message-key epochs refresh every 10 messages from a retained session root; this is **not** a forward-secure Double Ratchet.
- The attack proxy terminates the local TLS connection and creates a separate TLS connection to the relay so it can inspect or alter application frames. It models a trusted/compromised TLS endpoint for teaching. It cannot decrypt E2EE payloads without the client session key.
- The bounded `dos` mode sends 20 local connection/authentication probes. It is a baseline demonstration, not a stress test or DoS protection claim.
- This project is not a production messenger, formal security proof, or independent security audit.

## Requirements

- Windows 11 (the desktop UI uses Swing and requires a graphical desktop session; terminal/backend commands work on a Java-supported OS).
- Java JDK 21, including `java`, `javac`, and `keytool`.
- Apache Maven 3.x.
- Git.
- VS Code is optional. Install the Java Extension Pack if you want to edit/run the project from VS Code.

Verify the tools in PowerShell:

```powershell
java -version
javac -version
keytool -help
mvn -version
git --version
code --version   # optional
```

`mvn -version` should show Java 21. If needed, set `JAVA_HOME` for the current PowerShell session to the installed JDK directory (adjust the path to your installation):

```powershell
$env:JAVA_HOME = 'C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
```

## Clone and build

Open PowerShell and clone the repository:

```powershell
git clone https://github.com/shahaanabbas-13/SecureConnect.git
Set-Location .\SecureConnect
```

Build the executable jar and run the configured JUnit suite:

```powershell
mvn clean package
```

The runnable jar is `target\secureconnect-1.0-SNAPSHOT.jar`. `mvn package` also builds and runs tests without first removing `target`; use `mvn clean package` for a clean rebuild. If Windows reports that it cannot delete a file under `target`, close running SecureConnect Java processes/terminals and retry the build.

You can print the command list at any time with:

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar help
```

## One-time local setup

Run these steps once from the repository root. Generated certificates, account data, and private keys are local-only and ignored by Git.

### 1. Create a local TLS certificate and client truststore

The relay uses the PKCS#12 keystore; clients and the attack proxy use the truststore. `keytool` prompts for passwords. Use passwords of at least six characters, remember them for the environment setup, and use dummy local values.

```powershell
New-Item -ItemType Directory -Force .\certs | Out-Null
keytool -genkeypair -alias secureconnect-local -keyalg RSA -keysize 3072 -storetype PKCS12 `
  -keystore .\certs\server.p12 -validity 365 -dname "CN=localhost" `
  -ext "SAN=dns:localhost,ip:127.0.0.1"
keytool -exportcert -alias secureconnect-local -keystore .\certs\server.p12 `
  -file .\certs\server.cer
keytool -importcert -noprompt -alias secureconnect-local -file .\certs\server.cer `
  -keystore .\certs\client-truststore.p12 -storetype PKCS12
```

The import command prompts for a new truststore password. It may differ from the server keystore password.

### 2. Generate Alice and Bob identity keys

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar identity-keygen Alice
java -jar target\secureconnect-1.0-SNAPSHOT.jar identity-keygen Bob
```

This creates `keys\Alice.ed25519.private`, `keys\Alice.ed25519.public`, and equivalent Bob files. **Never share or commit the `.private` files.** Exchange the public keys through a trusted channel and compare the SHA-256 fingerprints printed by the command. The terminal client pins the peer key using an environment variable; the desktop UI loads `keys\<peer>.ed25519.public` and asks you to confirm that you checked the fingerprint.

Key generation refuses to overwrite an existing identity. If you already have identity files, keep and use them; do not generate replacements unless intentionally rotating an identity and updating the peer's verified pin.

### 3. Account setup

Accounts are created by choosing **Register** in the terminal/desktop client the first time each username connects. Choose a password between 12 and 128 characters. Later connections use **Login**. The default account store is `data\accounts.properties`; it is created automatically and should remain local.

## Run the terminal chat

Use three PowerShell windows, all opened at the repository root. Register the accounts the first time; on later runs choose login. Do not type the `PS C:\...>` prompt characters shown in examples.

### Terminal 1: start the TLS relay

```powershell
$env:SECURECONNECT_TLS_KEYSTORE = (Resolve-Path .\certs\server.p12).Path
$env:SECURECONNECT_TLS_KEYSTORE_PASSWORD = '<server keystore password>'
java -jar target\secureconnect-1.0-SNAPSHOT.jar server
```

The relay listens on `127.0.0.1:5050` by default. Keep this terminal open.

### Terminal 2: start Bob and pin Alice's identity

```powershell
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
$env:SECURECONNECT_TRUSTED_PEER_KEY = (Get-Content .\keys\Alice.ed25519.public -Raw).Trim()
java -jar target\secureconnect-1.0-SNAPSHOT.jar client Bob Alice
```

### Terminal 3: start Alice and pin Bob's identity

```powershell
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
$env:SECURECONNECT_TRUSTED_PEER_KEY = (Get-Content .\keys\Bob.ed25519.public -Raw).Trim()
java -jar target\secureconnect-1.0-SNAPSHOT.jar client Alice Bob
```

For each account's first connection, select `register` when prompted and enter a password of at least 12 characters. Start both clients so each can verify the other's signed ephemeral key and establish the encrypted session. Send a message from Alice with:

```text
/to Bob Hello Bob!
```

Bob sees the plaintext only after local sequence/tag verification. Use `/to Alice <message>` from Bob. Type `/logout` to close an account session or `/quit` to exit the client. Stop the relay with Ctrl+C.

To use a different relay port, start `server 5055` and pass the host/port to both clients, for example `client Bob Alice 127.0.0.1 5055`.

## Run the desktop chat

The desktop is a Swing front end to the same `ChatClient` used by the terminal mode; encryption and decryption are real client operations, not UI-only effects. Launch two desktop processes for a two-person conversation. Use two PowerShell windows from the project root.

### Desktop window 1: Bob

```powershell
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
java -jar target\secureconnect-1.0-SNAPSHOT.jar desktop Bob Alice
```

### Desktop window 2: Alice

```powershell
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
java -jar target\secureconnect-1.0-SNAPSHOT.jar desktop Alice Bob
```

In each window:

1. Choose **Register** for a new account, or **Login** for an existing account.
2. Confirm that the displayed SHA-256 fingerprint matches the peer's fingerprint that you verified through a trusted channel, then select the verification checkbox.
3. Select **Connect securely**. Once both users are connected, the session status should show verified identity and an active X25519 + HKDF session.
4. Compose and send a message. The chat shows the local plaintext; expand its encrypted payload to inspect the SC1 envelope. The recipient bubble appears only after sequence and GCM-tag checks succeed.
5. Use **Crypto trace**, **Network**, **Keys & session**, **Attack lab**, and **Evaluation** to inspect actual client callbacks, packet metadata, security state, controlled attack output, and saved evaluation data.

The desktop UI needs a graphical Windows session. To connect through an attack proxy, set the relay keystore and truststore environment variables in the PowerShell window before launching the desktop; the Attack lab child process inherits that environment. Set the desktop relay port to `5051` when connecting through the default proxy.

## Open the security dashboard

With the relay or clients generating events, open another PowerShell window at the project root:

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar dashboard
```

The dashboard reads `data\security-events.tsv` by default and refreshes automatically. It summarizes local authentication, session, attack, and message-routing events. Search/filter the audit trail, sort a column, and select a row to inspect its recorded fields. The log does not contain plaintext messages, passwords, secret keys, or ciphertext. To use a different local log path, set `SECURECONNECT_EVENT_LOG` before launching the server, clients, and dashboard that should share it.

## Run the attack lab

Use only the localhost test relay and dummy accounts/messages. The command-line lab gives the clearest reproducible setup; each attack mode is one scenario. Stop the proxy with Ctrl+C before switching modes. See [docs/attack-lab.md](docs/attack-lab.md) for detailed scenario notes.

Start the normal relay as described above. In a second PowerShell window, configure **both** TLS sides for the proxy and start a mode:

```powershell
$env:SECURECONNECT_TLS_KEYSTORE = (Resolve-Path .\certs\server.p12).Path
$env:SECURECONNECT_TLS_KEYSTORE_PASSWORD = '<server keystore password>'
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
java -jar target\secureconnect-1.0-SNAPSHOT.jar attack-proxy eavesdrop
```

The proxy listens on `127.0.0.1:5051` and connects upstream to `127.0.0.1:5050`. In two additional terminals, start Bob and Alice clients as in the terminal demo but use port `5051`:

```powershell
# Bob pins Alice's public identity key
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
$env:SECURECONNECT_TRUSTED_PEER_KEY = (Get-Content .\keys\Alice.ed25519.public -Raw).Trim()
java -jar target\secureconnect-1.0-SNAPSHOT.jar client Bob Alice 127.0.0.1 5051
```

```powershell
# Alice pins Bob's public identity key
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
$env:SECURECONNECT_TRUSTED_PEER_KEY = (Get-Content .\keys\Bob.ed25519.public -Raw).Trim()
java -jar target\secureconnect-1.0-SNAPSHOT.jar client Alice Bob 127.0.0.1 5051
```

Use the same account password/action as the normal demo. Send a message and observe the proxy terminal, client security output, and dashboard. The expected behavior depends on the selected scenario:

| Mode | Demonstration | Expected observation |
|---|---|---|
| `eavesdrop` | Observe an outgoing encrypted frame. | Proxy reports sender/recipient, sequence/key epoch, and envelope size; no plaintext is available. |
| `tamper` | Modify the first intercepted encrypted envelope. | Receiver rejects it when AES-GCM authentication fails; modified plaintext is not displayed. |
| `replay` | Forward the first captured SEND frame a second time. | Receiver accepts the original once and rejects the duplicate sequence. |
| `key-substitution` | Change a signed ephemeral-key announcement. | A client reports pinned-identity/signature rejection; a mutually authenticated peer session does not form. |
| `masquerade` | Rewrite Mallory's claimed login name to Alice. | Wrong credentials are rejected by account verification; if authentication is made to proceed, the signed identity key still must match the peer's Alice pin. Use a registered Alice account and Mallory identity to observe the identity boundary. |
| `dos` | Send the bounded local burst. | Reports completion of up to 20 short TLS authentication probes. This is not an exhaustion test. |

To run a different proxy mode, log out both clients, stop the proxy, launch `attack-proxy <mode>`, and reconnect the clients through port `5051`. The desktop Attack lab starts the proxy as a child process; its launch terminal must have the same TLS environment variables.

## Run security and performance evaluations

### Unit tests and package

```powershell
mvn package
```

The build runs the JUnit 5 suite and recreates the runnable jar.

### Message-layer attack-control evaluation

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar security-evaluation 500
```

This runs 500 local trials each for tampering, duplicate replay, out-of-order sequence, and wrong key version. It writes a CSV to `experiments\results`. These are deterministic control checks, not live network attack rates.

### Cryptography microbenchmark

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar benchmark 200 100
```

This measures the in-memory plaintext-copy baseline and the protected AES-GCM encrypt/decrypt/round-trip paths at 1 KB, 10 KB, 100 KB, and 1 MB. It writes raw samples, summary CSV, and run metadata. It excludes TLS, login, UI, and disk I/O. Repeat independent processes before drawing conclusions.

To render charts from a summary file:

```powershell
java -jar target\secureconnect-1.0-SNAPSHOT.jar benchmark-chart .\experiments\results\<summary-file>.csv
```

### TLS-relay end-to-end benchmark

Keep the TLS relay running, log out Alice and Bob from other clients, and run this in a client-configured PowerShell window. The accounts must already exist. The command prompts for each password:

```powershell
$env:SECURECONNECT_TLS_TRUSTSTORE = (Resolve-Path .\certs\client-truststore.p12).Path
$env:SECURECONNECT_TLS_TRUSTSTORE_PASSWORD = '<truststore password>'
java -jar target\secureconnect-1.0-SNAPSHOT.jar network-benchmark Alice Bob 100
```

This measures delivery through the TLS relay at the same four payload sizes, including sender encryption, socket I/O, relay routing, and receiver decryption. Account login and session establishment are outside measured samples. Results include raw samples, a summary CSV, and metadata under `experiments\results`. Use several fresh runs and aggregate matching summaries for more reliable analysis:

```powershell
$summaries = Get-ChildItem .\experiments\results\secureconnect-network-*-summary.csv |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 5
java -jar target\secureconnect-1.0-SNAPSHOT.jar network-benchmark-aggregate $summaries.FullName
```

Generated experiment outputs are ignored by Git by default. Review and copy the artifacts you intend to preserve as research evidence.

## Command reference

Run `java -jar target\secureconnect-1.0-SNAPSHOT.jar help` for the authoritative CLI syntax. Common commands:

| Purpose | Command |
|---|---|
| Start relay | `java -jar target\secureconnect-1.0-SNAPSHOT.jar server [port]` |
| Start console client | `java -jar target\secureconnect-1.0-SNAPSHOT.jar client <username> <peer> [host] [port]` |
| Start desktop client | `java -jar target\secureconnect-1.0-SNAPSHOT.jar desktop [username] [peer] [host] [port]` |
| Generate identity | `java -jar target\secureconnect-1.0-SNAPSHOT.jar identity-keygen <username>` |
| Start attack proxy | `java -jar target\secureconnect-1.0-SNAPSHOT.jar attack-proxy <mode> [listenPort] [targetHost] [targetPort]` |
| Open security dashboard | `java -jar target\secureconnect-1.0-SNAPSHOT.jar dashboard` |
| Run security trials | `java -jar target\secureconnect-1.0-SNAPSHOT.jar security-evaluation [trials] [output-directory]` |
| Run crypto benchmark | `java -jar target\secureconnect-1.0-SNAPSHOT.jar benchmark [iterations] [warmup] [output-directory]` |
| Run TLS network benchmark | `java -jar target\secureconnect-1.0-SNAPSHOT.jar network-benchmark <sender> <receiver> [iterations] [host] [port]` |

### Environment variables

| Variable | Used by | Purpose |
|---|---|---|
| `SECURECONNECT_TLS_KEYSTORE` | Relay and attack proxy | Path to the server-side PKCS#12 key store. |
| `SECURECONNECT_TLS_KEYSTORE_PASSWORD` | Relay and attack proxy | Keystore password. |
| `SECURECONNECT_TLS_TRUSTSTORE` | Client, attack proxy, TLS benchmark | Path to truststore containing the local relay certificate. |
| `SECURECONNECT_TLS_TRUSTSTORE_PASSWORD` | Client, attack proxy, TLS benchmark | Truststore password. |
| `SECURECONNECT_TRUSTED_PEER_KEY` | Console client; optional desktop override | Base64 Ed25519 public key for the peer. Desktop normally reads `keys\<peer>.ed25519.public`. |
| `SECURECONNECT_ACCOUNT_STORE` | Relay | Optional account registry path; default `data\accounts.properties`. |
| `SECURECONNECT_EVENT_LOG` | Relay, clients, dashboard | Optional shared audit path; default `data\security-events.tsv`. |

PowerShell environment variables apply to that window and child processes only. Configure each terminal that starts a process; the desktop attack proxy inherits the environment of the PowerShell window that launched the desktop.

## Project layout

```text
src/main/java/com/secureconnect/
  attacks/       localhost TLS-terminating attack proxy
  client/        terminal client and Swing desktop chat
  crypto/        AES-GCM, envelope encoding, HKDF message-key schedule
  experiments/   security trials, benchmarks, aggregation, charts
  keymanagement/ Ed25519 identity keys and signed X25519 exchange
  security/      account service, TLS, audit log, replay guard, dashboard
  server/        TLS relay, account-bound sessions, encrypted routing
  Main.java      command dispatcher
src/test/java/   JUnit unit/security tests
docs/            architecture, attack-lab, and evaluation notes
experiments/     generated research output (results ignored by Git)
```

## Troubleshooting

**`set environment variable SECURECONNECT_TLS_KEYSTORE`** — Set the server keystore path and password in the same PowerShell window where the relay or attack proxy is launched.

**`set environment variable SECURECONNECT_TLS_TRUSTSTORE`** — Set the client truststore path and password in each console/desktop client window and in the proxy window.

**`peer key signature did not match the pinned identity key`** — The configured peer public key does not match the key used by that account. Check that each user pins the other user's public key, compare fingerprints out of band, and ensure the expected private identity file is present.

**`Connection refused`** — Start the relay first. Check the port: direct clients use 5050; clients routed through the attack proxy use 5051. Confirm the proxy has printed that it is listening.

**`key files already exist`** — This protects an existing identity from accidental replacement. Reuse those files or intentionally rotate the identity and update the peer pin; don't delete a private key casually.

**Login fails or is temporarily blocked** — Choose Register only for a new username; use Login for an existing account and the same local account store. Five failed attempts temporarily throttle that account for about one minute; the throttle is in memory and resets when the relay restarts.

**Desktop cannot send yet** — Both clients must be logged in, the peer must be connected, and the signed identity exchange must complete. The composer enables after the authenticated end-to-end session becomes active.

**Maven cannot delete files under `target`** — Close running Java applications that use the jar/classes and retry `mvn clean package`.

## Further documentation

- [Architecture and trust boundaries](docs/architecture.md)
- [Controlled attack lab guide](docs/attack-lab.md)
- [Evaluation results and methodology](docs/evaluation-results.md)
- [`.gitignore`](.gitignore) excludes local account data, key material, certificates, and generated results.
