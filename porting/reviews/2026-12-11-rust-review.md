# Rust review: librumble (`mumble-proto`, `mumble-crypto`, `mumble-client`, `mumble-server`)

Data: 2026-12-11. Commit esaminato: `ac75709` (`origin/main`). Revisione in sola lettura: nessuna modifica al codice.
Metodo: skill `beautiful-rust:rust-review` (riferimento `rust-best-practices`), regole di progetto di
`librumble/CLAUDE.md`, `librumble-bot/CLAUDE.md`, `near/docs/process/LESSONS.md` e la sezione code-style di
`rumble/CLAUDE.md`. I consumatori (`rumble`, `librumble-bot`) sono stati letti, non modificati.

## Sintesi

`librumble` implementa il lato client del protocollo Mumble: framing TCP con limite e lettura cancel-safe, TLS,
handshake, keep-alive, OCB2, sessione voce Opus, regola di trasporto UDP/tunnel. Ho trattato tutti i crate come
**libreria** (API pubblica usata da due consumatori), quindi con le regole di design API in forma stretta. Edizione
2021, MSRV 1.85.

Il codice è disciplinato: nessun `unsafe` nel codice di libreria, errori tipizzati con `Display`/`source`, lettura
cancel-safe dimostrata dai test, percorso voce senza allocazioni dimostrato con un allocatore contatore, parser
borrowing con limite di profondità, segreti dell'`Authenticate` azzerati. fmt, clippy `-D warnings`, rustdoc e i 357
test passano.

Il problema più importante è un **overflow dello stack innescabile dal server** (finding 1, verificato): con la
feature `legacy-udp` (attiva di default, quindi in `rumble`), un payload `UDPTunnel` fatto di byte `0xF8` manda in
ricorsione `VarintReader::read_u64` fino ad abortire il processo. Seguono una scorciatoia di `mumble-crypto` che salta
l'autenticazione con un tag vuoto (finding 2) e le credenziali tenute in `String` non azzerate (finding 3), che
`librumble-bot` aggira con una guardia propria.

Sul piano della divisione delle responsabilità, `librumble` contiene pochissima logica specifica di un'applicazione;
il caso più grosso di duplicazione è il riduttore dello stato del server (albero dei canali e utenti), scritto due
volte con semantiche diverse in `rumble` e in `librumble-bot`.

## Esiti di fmt, clippy e test

Tutti con `CARGO_BUILD_JOBS=2`, rustc 1.97.0, un comando alla volta, nessun server reale, nessun esempio di rete.

| Comando | Esito |
| --- | --- |
| `cargo fmt --check` | pulito (exit 0) |
| `cargo clippy -p mumble-proto --all-targets -- -D warnings` | pulito |
| `cargo clippy -p mumble-crypto --all-targets -- -D warnings` | pulito |
| `cargo clippy -p mumble-client --all-targets -- -D warnings` | pulito |
| `cargo clippy -p mumble-server --all-targets -- -D warnings` | pulito |
| `cargo test -p mumble-proto` | 3 passati |
| `cargo test -p mumble-crypto` | 11 passati |
| `cargo test -p mumble-client` | lib 321 passati, 1 ignorato; `alloc_free_voice` 11; `transport_timeline` 8; doc-test 3 |
| `cargo test -p mumble-server` | 0 test (crate vuoto) |
| `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps` | pulito |
| `cargo clippy -p mumble-client --all-targets -- -W clippy::pedantic` (informativo) | 216 avvisi nella lib: 79 `missing_errors_doc`, 64 `doc_markdown`, 63 `must_use`, circa 100 cast (`cast_possible_truncation` e simili, quasi tutti nel parsing che imita la semantica C++), 9 `match_wildcard_for_single_variants` (solo nei test) |
| `cargo clippy -p <crate> --lib -- -W missing_docs` (informativo) | `mumble-client` 161 elementi pubblici senza doc, `mumble-proto` 32, `mumble-crypto` 4 |

Verifica aggiuntiva del finding 1: un crate di prova fuori dal repository (dipendenza `path` da `mumble-client`,
`target/` proprio, poi cancellato) chiama `VoiceSession::decode_tunnel_packet_raw` su una sessione legacy con un
payload `0x80` seguito da N byte `0xF8`, in un thread con lo stack di 2 MiB di un worker Tokio. Esito (build debug):
N = 1 000 ritorna `Err(UnrecognizedPacket)`; N = 100 000 e N = 1 000 000 terminano con
`fatal runtime error: stack overflow, aborting` (exit 134).

## Finding

Severità: **critico** (bug di sicurezza o perdita di dati sfruttabile senza condizioni), **alto** (crash o falla
innescabile da remoto, o errore di API che diventa breaking), **medio** (funziona ma viola una regola con un costo
reale), **basso** (stile, documentazione, rifinitura). Non ho trovato finding critici.

### Alto

#### 1. Overflow dello stack nel varint legacy, innescabile dal server (`crates/mumble-client/src/udp/legacy.rs:142`, `crates/mumble-client/src/voice.rs:1100-1112`)
**Regola:** "Any recursive or iterative walk over a tree/graph whose shape comes from an untrusted remote peer needs
an explicit depth cap or must be rewritten as an iterative walk" (`rumble/CLAUDE.md`, ripresa in
`librumble-bot/CLAUDE.md`); panic/abort su percorsi raggiungibili da input esterno (rust-review, "Correctness and
soundness").
**Problema:** il marcatore `0xF8` ("valore negato") richiama `read_u64` in modo ricorsivo, un livello per byte. La
profondità è limitata solo dalla lunghezza del buffer. Sulla UDP il datagramma è piccolo (1 020 byte, innocuo), ma
`tunnel_event` controlla solo `payload.len() <= 1`: un payload `UDPTunnel` arriva fino al limite di frame (default
`0x7fffff`, circa 8 MiB). Un server che si dichiara pre-1.5 nel suo `Version` (lo decide il server) e manda un tunnel
di 100 kB di `0xF8` fa abortire l'intero processo: verificato sopra. L'abort non si recupera con `catch_unwind`.
Anche `VarintReader` è pubblico, quindi chiunque lo usi su un buffer grande è esposto.
**Fix:** rendere `read_u64` iterativo (il C++ applica `0xF8` una volta sola in pratica; un doppio `0xF8` non ha senso)
e rifiutare un payload tunnel più grande di `MAX_UDP_PACKET_SIZE`, come fa il server:

```rust
// udp/legacy.rs: read_u64 becomes a wrapper; the negation marker is applied once, never nested.
pub fn read_u64(&mut self) -> Result<u64, UnexpectedEof> {
    let negated = self.buf.get(self.pos).is_some_and(|&b| b & 0xFC == 0xF8);
    if negated {
        self.pos += 1;
    }
    let value = self.read_u64_plain()?; // the existing decoding, with the 0xF8 marker rejected as malformed
    Ok(if negated { !value } else { value })
}

// voice.rs, in tunnel_event
if payload.len() <= 1 || payload.len() > MAX_UDP_PACKET_SIZE {
    return Err(VoiceSessionError::UnrecognizedPacket);
}
```
Aggiungere un test con una catena lunga di `0xF8` (deve tornare un errore, non abortire).

#### 2. `CryptOcb2::decrypt` accetta un tag vuoto senza autenticare e va in panic con un tag lungo (`crates/mumble-crypto/src/lib.rs:268-275`)
**Regola:** un'API sicura non deve permettere di saltare l'autenticazione AEAD; nessun panic su input del chiamante
(C-VALIDATE, Rust API Guidelines; M-PANIC-ON-BUG, Microsoft Pragmatic Rust).
**Problema:** con `tag.is_empty()` la funzione ritorna `Ok(())` senza confrontare nulla: decifrazione non
autenticata da un'API pubblica di crittografia. Con `tag.len() > 16` l'indicizzazione `computed_tag[..tag.len()]`
va in panic. `mumble-client` passa sempre 3 byte, quindi oggi non è raggiungibile dalla rete, ma il crate è pubblico
e la sua documentazione dice che un tag più corto "confronta solo quei byte", senza dire che zero byte non
confrontano niente. Inoltre la doc non avverte che `out` contiene testo in chiaro non autenticato anche quando
ritorna `Err` (`mumble-client` lo azzera, un altro chiamante no).
**Fix:**
```rust
if tag.is_empty() || tag.len() > TAG_SIZE {
    return Err(AuthenticationFailed);
}
```
e nella doc: "On `Err`, `out` holds unauthenticated bytes; zero it before reuse." Test per tag vuoto e tag di 17 byte.

#### 3. Le credenziali non sono un tipo segreto (`crates/mumble-client/src/handshake.rs:101-105, 155-156`)
**Regola:** "Secrets (passwords, tokens, private keys) live in zeroizing types with a redacted `Debug` and no
`Display`" (`librumble-bot/CLAUDE.md`); "Buffers holding ... secret material should use `zeroize`" (`rumble/CLAUDE.md`).
**Problema:** `Credentials` ha `password: Option<String>` e `tokens: Vec<String>` pubblici, `Clone`, nessun azzeramento.
Il `Debug` è redatto (bene), ma ogni copia resta in memoria liberata; `build_authenticate_message` clona di nuovo i
segreti (poi azzerati da `SecretAuthenticate`, ma l'originale del chiamante no). `librumble-bot` ha dovuto scrivere
`CredentialsGuard` (`mumble-bot/src/connect.rs:335-360`) per svuotare a mano la struttura della libreria; `rumble`
costruisce `Credentials` da una `String` in chiaro (`net/bridge.rs:826`).
**Fix (breaking, da fare nella prossima release breaking):** campi privati e azzeramento al drop.
```rust
#[derive(Clone, Default, zeroize::ZeroizeOnDrop)]
pub struct Credentials {
    #[zeroize(skip)]
    username: String,
    password: Option<Zeroizing<String>>,
    tokens: Vec<Zeroizing<String>>,
}
impl Credentials {
    pub fn new(username: impl Into<String>) -> Self { /* ... */ }
    pub fn with_password(mut self, password: Zeroizing<String>) -> Self { /* ... */ }
    pub fn with_token(mut self, token: Zeroizing<String>) -> Self { /* ... */ }
}
```
Il `Debug` scritto a mano resta.

### Medio

#### 4. Il materiale di chiave voce circola in tipi clonabili e non azzerati (`crates/mumble-client/src/handshake.rs:181`, `crates/mumble-client/src/message.rs:50`, `crates/mumble-client/src/voice.rs:183-191`)
**Regola:** come il finding 3 (zeroize per chiavi e nonce).
**Problema:** la chiave OCB2 e i nonce viaggiano come `mumble_proto::tcp::CryptSetup` (`Vec<u8>` semplici) dentro
`HandshakeOutcome::crypt_setup`, `Message::CryptSetup` ed `Event` (tutti `Clone`), e come array in
`CryptSetupUpdate::InitialKeyExchange` (`Clone`). Il `Debug` è redatto ovunque, ma nessuna copia viene azzerata; lo
stato `VoiceCryptState` invece lo è, quindi la protezione è a metà.
**Fix:** non breaking: un `Drop` che azzera `key`/`client_nonce`/`server_nonce` in un wrapper `SecretCryptSetup`
usato da `HandshakeOutcome`, e `CryptSetupUpdate` con campi `Zeroizing<[u8; 16]>` e `ZeroizeOnDrop`. Breaking (da
valutare): togliere `Clone` da `CryptSetupUpdate`.

#### 5. Un decoder Opus per ogni `sender_session` scelto dal server, senza limite (`crates/mumble-client/src/voice.rs:593, 1157-1161`)
**Regola:** risorse allocate in base a input remoto devono essere limitate (stessa logica della regola sulla
profondità degli alberi del server); "never leave dangling ids" (`rumble/CLAUDE.md`).
**Problema:** `decode_event` crea un decoder (decine di kB di stato libopus) per ogni nuovo `sender_session` e lo tiene
finché il chiamante non chiama `forget_sender`. Il chiamante lo fa sugli `UserRemove`, ma un pacchetto con un
`sender_session` che non appartiene a nessun utente (server difettoso o malevolo, anche via tunnel) crea un decoder
che nessuno rimuoverà mai. Memoria non limitata per tutta la sessione.
**Fix:** un tetto configurabile (per esempio 256 decoder) con espulsione del meno recente, oppure il rifiuto del
pacchetto oltre il tetto con un errore dedicato; documentare il tetto in `VoiceSession`.

#### 6. Lo stato raccolto durante l'handshake non ha limite (`crates/mumble-client/src/handshake.rs:309-331`)
**Regola:** input remoto non limitato in memoria (stesso principio del finding 5).
**Problema:** prima di `ServerSync`, `collect_outcome` accumula ogni `ChannelState`/`UserState` in due `Vec`. Il solo
limite è il tempo (25 s di `establish`; nessuno con `perform_handshake`/`from_stream`). Un server può riempire GB in
quel tempo; `librumble-bot` applica il suo tetto di utenti solo dopo, sull'`HandshakeOutcome` già in memoria.
**Fix:** un limite in `ConnectionOptions` (per esempio `with_handshake_state_limit(n)`), con un nuovo
`HandshakeError::TooManyStates` (l'enum va reso `#[non_exhaustive]`, finding 7).

#### 7. Enum pubblici senza `#[non_exhaustive]`, in modo incoerente (`connection.rs:94, 218`; `message.rs:28, 114`; `tcp.rs:183`; `handshake.rs:210`; `voice.rs:319, 454`; `voice_crypto.rs:40, 60`; `udp.rs` `UdpDecodeError`; `codec.rs` `OpusError`)
**Regola:** C-STRUCT-PRIVATE / evoluzione dell'API (Rust API Guidelines, "Future proofing"); rust-review: "public enums
that should be `#[non_exhaustive]`".
**Problema:** `ConnectError`, `EstablishError`, `ClientType`, `FallbackCause`, `LimitExceeded` sono
`#[non_exhaustive]`; `SendError`, `MessageError`, `FramingError`, `HandshakeError`, `VoiceSessionError`,
`EncryptError`, `DecryptError`, `UdpDecodeError`, `OpusError` no. Aggiungere una variante (servirebbe per i finding
2, 5, 6) è quindi un cambio breaking. `Message` ed `Event` seguono il catalogo del protocollo: la scelta di tenerli
esaustivi è legittima ma va scritta (come fa `ping::Tick`).
**Fix:** una sola release breaking che aggiunge `#[non_exhaustive]` agli enum di errore, prima dei cambi dei finding
2, 3, 5, 6; per `Message`/`Event` una riga di doc che dice se restano esaustivi e perché.

#### 8. Le regole del progetto non sono imposte dagli strumenti (`Cargo.toml` del workspace, tutti i `lib.rs`)
**Regola:** `librumble-bot/CLAUDE.md` ("workspace lints as in near plus `missing_docs`; no `unwrap`/`expect`/`panic`
outside tests; every `#[allow]`/`#[expect]` carries a `reason`; `unsafe_code` is denied"); rust-review §5.
**Problema:** il workspace non ha una tabella `[lints]` né `#![forbid(unsafe_code)]`/`#![warn(missing_docs)]`. Effetti
misurati: 161 elementi pubblici senza doc in `mumble-client` (per esempio `udp::decode`/`encode`/`UdpMessage`,
`VoiceSession::format`, i campi di `Frame`, `ClientInfo`, `Credentials`, `HandshakeOutcome`, le varianti di
`Message`), 32 in `mumble-proto`, 4 in `mumble-crypto`; nessuna doc di crate per i tre crate; quattro
`#[allow(deprecated)]` senza `reason` (`udp.rs:177, 254, 261, 268`). Nessun `unsafe` fuori dai test (l'unico, nel
test dell'allocatore, è giustificato con `// SAFETY:`): il divieto oggi è rispettato per disciplina, non imposto.
**Fix:**
```toml
[workspace.lints.rust]
unsafe_code = "deny"          # forbid would block the test allocator; allow it there with a reason
missing_docs = "warn"
[workspace.lints.clippy]
unwrap_used = "warn"
expect_used = "warn"
panic = "warn"
allow_attributes_without_reason = "warn"
```
più `[lints] workspace = true` in ogni crate; `#[expect(deprecated, reason = "the tests cover the deprecated API")]`
al posto degli `#[allow]`. I lint di BeautifulRust (`lints/lints.toml`, `lints/clippy.toml`) avrebbero intercettato
i finding 8, 13 e parte del 14.

#### 9. `connect_host` apre una connessione per indirizzo risolto senza aggancio per il budget (`crates/mumble-client/src/connect/dial.rs:78-91`)
**Regola:** vincolo del server documentato dalla libreria stessa (Murmur banna oltre 10 connessioni in 120 s);
API che rende difficile l'uso scorretto (C-CALLER-CONTROL).
**Problema:** un nome con molti indirizzi apre fino a una connessione TCP per indirizzo; la doc dice che il budget è
del chiamante, ma `connect_host` passa `|| {}` come `on_tcp_connected`, quindi il chiamante non può contare i
tentativi né limitarne il numero senza riscrivere il ciclo con `connect_address`. `librumble-bot` lo fa
(budget proprio); `rumble` usa `connect_host` e non ha budget.
**Fix (additivo):** `connect_host_with(host, port, config, timeouts, max_addresses, on_tcp_connected: impl FnMut(SocketAddr))`
e `connect_host` come caso particolare.

#### 10. Nessun aiuto per fissare il certificato del server (`crates/mumble-client/src/tls.rs:31-79, 135-137`)
**Regola:** responsabilità di sicurezza condivisa (vedi "Divisione delle responsabilità", punto b2).
**Problema:** il verificatore accetta qualsiasi certificato, per scelta documentata (modello di fiducia di Mumble), e
lascia al chiamante il controllo con `peer_certificates`. `rumble` lo fa prima di mandare la password
(`net/bridge.rs:789-805`, SHA-256 con confronto a tempo costante); `librumble-bot` non lo fa: la password del bot va a
qualunque server TLS si presenti, quindi un attaccante sul percorso la cattura.
**Fix (additivo):** in `tls`, `fn certificate_fingerprint(cert: &CertificateDer) -> [u8; 32]` e un verificatore
`PinnedServerCert { expected: Option<[u8; 32]> }` che fallisce l'handshake TLS se l'impronta non corrisponde e la
espone se assente (TOFU); la memorizzazione resta dell'applicazione.

### Basso

#### 11. I contatori `late`/`lost` possono scendere sotto zero e diventare `u32::MAX` (`crates/mumble-client/src/voice_crypto.rs:382-384`)
**Regola:** overflow/underflow di interi su percorsi raggiungibili (rust-review, "Correctness").
**Problema:** un pacchetto in ritardo applica `lost_delta = -1` con `wrapping_add(-1 as u32)`. Se `lost` è 0 (per
esempio subito dopo un resync del nonce lato server, dove i pacchetti precedenti non sono stati contati come persi)
diventa 4 294 967 295 e viene mandato al server nel `Ping` e mostrato nelle statistiche. Mi risulta che il client
ufficiale 1.5 limiti a zero questi contatori (`CryptStateOCB2.cpp`, da verificare sul sorgente). Inoltre
`self.good += 1` e `self.resync += 1` (righe 382, 191) non usano la stessa aritmetica esplicita.
**Fix:** `self.lost = self.lost.saturating_add_signed(lost_delta)` e lo stesso per `late`; `good`/`resync` con
`wrapping_add(1)`.

#### 12. `Debug` mancante su tipi pubblici, anche dove servirebbe redatto (`voice.rs:590`, `voice_crypto.rs:120`, `codec.rs:175, 278`, `mumble-crypto/src/lib.rs:106`)
**Regola:** C-DEBUG (Rust API Guidelines); "Any type holding a secret must hand-write its `Debug` impl and redact"
(`rumble/CLAUDE.md`).
**Problema:** `VoiceSession`, `VoiceCryptState`, `CryptOcb2`, `Encoder`, `Decoder` non implementano `Debug`: un
chiamante non può derivare `Debug` su una struttura che li contiene (i consumatori scrivono `Debug` a mano o rinunciano).
**Fix:** `Debug` scritto a mano: `VoiceCryptState { good, late, lost, resync, .. }` senza chiave né nonce,
`CryptOcb2 { .. }`, `Encoder { channels }`, `VoiceSession { format, decode_channels, senders: decoders.len(), .. }`.

#### 13. Commenti non senza tempo, riferimenti storici e a file assenti (vari)
**Regola:** "Timeless comments: no 'now', 'currently', 'today', 'new', 'old'" (`librumble-bot/CLAUDE.md`, `near/CLAUDE.md`).
**Problema:** `voice_crypto.rs:118` ("until now"), `handshake.rs:185` ("Previously silently discarded"), `message.rs:4`
("there used to be"), `tcp.rs:115` ("used to list"), `udp.rs:3` ("the old truth table"), `voice.rs:100` ("previously
silently discarded"), `ping.rs:189` ("All-zero until STEP 6 wires up", per giunta falso: `VoiceCryptState` fornisce i
valori). 21 commenti citano `PORTING.md`, che non è nel repository; molti citano `STEP_n`/`DEV-n`. La rustdoc
pubblica parla di storia di sviluppo invece che di comportamento.
**Fix:** riscrivere quei commenti al presente descrivendo il comportamento; sostituire `PORTING.md §x` con il
riferimento al sorgente upstream o a un file di `porting/` che esiste.

#### 14. `unwrap`/`assert` senza giustificazione nel codice di libreria (`udp/legacy.rs:367-379`, `voice_crypto.rs:233, 368`, `mumble-crypto/src/lib.rs:151, 228`)
**Regola:** "no `unwrap()`/`expect()` outside tests and provably infallible cases (comment why)" (`near/CLAUDE.md`).
**Problema:** i cinque `try_into().unwrap()` di `parse_legacy_ping` sono infallibili (lunghezza controllata prima) ma
senza commento; gli `assert_eq!` di lunghezza sono invarianti interni ragionevoli ma non documentati come `# Panics`
dove l'API è pubblica (`CryptOcb2::encrypt/decrypt` lo documentano, bene).
**Fix:** `let [a, b, c, d, ..] = data else { return None };` oppure `<[u8; 4]>::try_from(&data[0..4]).ok()?`, che
eliminano l'`unwrap`; per gli `assert` interni un commento che nomina l'invariante.

#### 15. Piccole asperità dell'API pubblica (vari)
**Regola:** C-CUSTOM-TYPE, C-GETTER, parametri `bool` nelle firme pubbliche (Rust API Guidelines, rust-review).
- `codec::Encoder::new(channels: u8, ..)` e `Decoder::new(channels: u8, ..)` accettano 0..=255 e falliscono a runtime,
  mentre `voice::DecodeChannels` esiste già: usare un enum `Channels { Mono, Stereo }`.
- `sample_rate()`, `preset()`, `bitrate()`, `uses_vbr()` prendono `&mut self` (dipende dal binding `opus`): da
  documentare o nascondere dietro un valore in cache.
- `toggle_vbr(enable: bool)`, `toggle_phase_inversion(enable: bool)`: meglio `set_vbr(Vbr::On)` o due metodi.
- `TransportPolicy::on_udp_ping_sent(&mut self, _now: Instant)`: parametro inutilizzato.
- `ServerSync.session.unwrap_or_default()` (`handshake.rs:325`): un `ServerSync` senza sessione diventa sessione 0 in
  silenzio; meglio un errore di handshake.
- `HandshakeError::Rejected` stampa il `Reject` con `{:?}` (`handshake.rs:221`): usare `reason` e il tipo in chiaro.

#### 16. Superficie riservata o parallela da sfoltire alla prossima release breaking (`Cargo.toml` di `mumble-client`, `tcp.rs`, `message.rs`, `ping.rs`, `udp.rs`)
**Regola:** niente generalità speculativa; un'API sola per ogni compito.
**Problema:** la feature `openssl = []` non fa nulla; `server` abilita un crate vuoto; `udp::UdpFallbackPolicy` è
deprecato; le funzioni libere non bufferizzate (`tcp::read_frame`, `message::read_message`/`write_message`,
`ping::send_ping`, `handshake::perform_handshake`, quest'ultima fissa su `ClientType::Regular`) duplicano `Connection`
senza le sue garanzie (cancel-safety, limiti, buffer riusato).
**Fix:** togliere `openssl`; spostare `perform_handshake`/`read_frame`/`read_message` sotto `#[doc(hidden)]` o
deprecarle, togliere `UdpFallbackPolicy` (già previsto dal log di WP-L05).

#### 17. Tipi generati del protocollo nell'API pubblica (vari)
**Regola:** "Convert an external/generated crate's types to this crate's own domain types at the module boundary"
(`rumble/CLAUDE.md`).
**Problema:** `Message`, `HandshakeOutcome`, `VoiceSession::new`, `classify_crypt_setup` espongono
`mumble_proto::tcp::*`. È una scelta deliberata (il modulo `connection` lo motiva con il §10 del piano di port) e
`mumble-proto` è un crate dello stesso workspace, quindi non è un errore; il costo è che ogni consumatore converte per
conto suo (`librumble-bot` lo fa, `rumble` porta i tipi grezzi in `NetEvent`) e che i segreti del finding 4 viaggiano
in quei tipi. Da considerare insieme al punto b1 della sezione seguente.

## Divisione delle responsabilità

### a) Logica di una sola applicazione dentro librumble

Poca, e innocua:
- `ClientType::Bot` è un campo del protocollo (`Authenticate.client_type`), non logica del bot: va bene qui.
- La documentazione cita `rumble` come caso d'uso in vari punti (`voice.rs:5-6, 634, 695`, `codec.rs:227, 457`,
  `message.rs:6`) e dimensiona `PLAIN_CAPACITY` su "the size both known consumers read datagrams into"
  (`voice.rs:617-619`). Non cambia il comportamento, ma lega la rustdoc a un consumatore: riscriverla in termini
  generali (finding 13).
- `PingPlan::tunnel` è opzionale per i client che non riproducono voce: è una scelta di protocollo documentata
  (ADR-0052 D-10), non logica del bot.
- Gli esempi `l02_check`, `l03_check`, `l04_bench` sono strumenti di verifica dei work package; stanno bene negli
  esempi, ma `l02_check` usa la password di `SuperUser` contro un server reale: le regole di `COMPAT_TESTING.md`
  vanno ricordate nella sua doc.

### b) Logica che rumble e librumble-bot reimplementano e che andrebbe in librumble

1. **Stato del server (albero dei canali, utenti).** `rumble/crates/rumble/src/state/roster.rs` (1 639 righe) e
   `librumble-bot/crates/mumble-bot/src/state/apply.rs` (1 635 righe) applicano entrambi `ChannelState`,
   `ChannelRemove`, `UserState`, `UserRemove` con la semantica dei campi opzionali (aggiornamenti parziali,
   `links_add`/`links_remove`, hash dei blob, cicli e profondità). Le semantiche divergono: su un `ChannelRemove` di un
   canale occupato `rumble` rifiuta e rimuove in cascata i figli vuoti, il bot riaggancia gli orfani alla radice. È
   esattamente la regola "niente id pendenti" applicata in due modi. Proposta: un riduttore puro
   `mumble_client::state` (nessun I/O, id tipizzati, profondità limitata, insieme di cambiamenti come risultato), su
   cui i due consumatori costruiscono eventi e interfaccia. Va contro la scelta del §10 ("nessun livello di logica
   oltre il protocollo"): **decisione del proprietario**, da registrare come ADR. Priorità: alta, perché è il punto in
   cui i due client si comportano già in modo diverso con lo stesso server.
2. **Fissaggio del certificato del server (TOFU).** `rumble/crates/rumble/src/net/trust_store.rs` calcola e
   confronta l'impronta; `librumble-bot` non fissa nulla (finding 10). L'impronta e il verificatore vanno in
   `tls`; l'archivio delle impronte resta all'applicazione.
3. **Contenitore dei segreti delle credenziali.** `librumble-bot` ha `secret.rs` (`Secret`) e `CredentialsGuard`;
   `rumble` passa la password in `String`. Con il finding 3 la guardia del bot sparisce.
4. **`PingStats` dai contatori di `VoiceCryptState`.** Costruito a mano in `rumble/.../net/voice.rs:1087-1089` e in
   `librumble-bot/.../voice/task.rs:423`, `io/writer.rs:464`, `stats.rs:173`. Basta
   `impl From<&VoiceCryptState> for PingStats` (additivo).
5. **Orologio dei ping e RTT.** Il bot ha `PingClock` (`voice/udp.rs`: timestamp crescenti, anello che abbina i pong
   per l'RTT UDP); `rumble` tiene la sua contabilità dei ping in `net/voice.rs`. Il `Ping` TCP di upstream porta anche
   `udp_packets`, `tcp_packets`, `udp_ping_avg/var`, `tcp_ping_avg/var`, che `PingStats` non ha. Un `PingClock`
   condiviso in `ping` potrebbe riempirli in un posto solo.
6. **Ciclo del socket UDP attorno a `VoiceSession`** (`rumble/.../net/voice.rs`, 2 338 righe;
   `librumble-bot/.../voice/task.rs`, 2 010 righe). Dopo WP-L05 le regole (trasporto, resync, keep-alive) sono già
   comuni; resta il ciclo `select!` con il socket. La libreria evita per scelta di possedere socket: proposta a bassa
   priorità, eventualmente dietro una feature, solo se il proprietario la vuole.

Da **non** spostare: il budget di connessioni per processo, il rate limiter e il backoff del bot (servono a molti bot
nello stesso processo), il jitter buffer e il mixer di `rumble` (audio dell'applicazione).

## Impatto sui consumatori

`rumble` è fissato a `c156822` (4 commit prima di `ac75709`), con le feature di default (`rustls`, `legacy-udp`).
`librumble-bot` è fissato a `ac75709` con `default-features = false, features = ["rustls"]` (niente `legacy-udp`).
Nessuno dei due usa `mumble-crypto` direttamente.

| Finding | rumble | librumble-bot | Cambio di API |
| --- | --- | --- | --- |
| 1 overflow nel varint legacy | **colpito**: su un server pre-1.5 (o che lo finge) `decode_tunnel_packet_into` (`net/voice.rs:1045`) può abortire il processo | non colpito (feature disattivata, voce rifiutata sui server legacy) | nessuno; correzione additiva |
| 2 tag vuoto in `mumble-crypto` | non colpito (passa sempre 3 byte tramite `mumble-client`) | non colpito | cambia il comportamento di un'API pubblica (da `Ok` a `Err`) |
| 3 `Credentials` | si rompe: struct literal in `net/bridge.rs:826` | si rompe: `connect.rs:346`, `io/mod.rs:23`; `CredentialsGuard` diventa superfluo | breaking |
| 4 chiavi in `CryptSetup` | usa `HandshakeOutcome::crypt_setup` e `Message::CryptSetup` | idem (`voice/mod.rs:180-293`) | additivo se si azzera nel `Drop`; breaking se si toglie `Clone` |
| 5 decoder senza limite | **colpito** (usa `decode_packet_into`/`decode_tunnel_packet_into`; chiama `forget_sender` solo sugli `UserRemove`) | non colpito (usa i percorsi `_raw_ref`, nessun decoder) | additivo (nuovo errore se `VoiceSessionError` diventa `#[non_exhaustive]`) |
| 6 stato dell'handshake senza limite | colpito | colpito (il tetto utenti si applica dopo) | additivo in `ConnectionOptions`; nuova variante di `HandshakeError` |
| 7 `#[non_exhaustive]` | i `match` esaustivi sugli errori vanno aggiornati | idem (circa 33 `match` sugli errori tra i due) | breaking, una volta sola |
| 9 `connect_host` e budget | usa `connect_host` senza budget | usa `connect_address` con budget proprio | additivo |
| 10 fissaggio del certificato | ha già il suo controllo; potrebbe usare quello comune | **colpito**: nessun controllo, password esposta a un MITM | additivo |
| 11 contatori `late`/`lost` | statistiche e `Ping` possono mostrare `u32::MAX` | idem | cambio di comportamento minimo |
| 12 `Debug` | può togliere i `Debug` scritti a mano attorno ai tipi | idem | additivo |
| 15 `Channels` al posto di `u8` | `Encoder::new` | `Encoder::new` | breaking |
| 16 superficie parallela | usa `Connection::from_stream` solo nei test | nessuna funzione colpita | breaking se rimosse |
| b1 riduttore di stato | sostituirebbe gran parte di `state/roster.rs` | sostituirebbe gran parte di `state/apply.rs` | nuovo modulo; adozione per decisione del proprietario |

Ordine consigliato: finding 1 e 2 subito (non breaking per i consumatori); 10, 9, 5, 4 e `From<&VoiceCryptState>`
come additivi; poi una sola release breaking con 3, 6, 7, 15, 16, con il passaggio dei pin coordinato nei due
consumatori (come nei controlli T7 di WP-L05).

## Punti di forza

- **Cancel-safety e limiti dimostrati, non solo dichiarati.** `FrameReader` riserva al più il resto del frame dopo
  aver controllato l'header, i test usano un lettore che cede un byte per poll e lasciano cadere il future a ogni
  confine; il limite di frame si applica dall'handshake in poi.
- **Percorso voce senza allocazioni con prova.** Le varianti `_into`/`_ref` lavorano in buffer del chiamante, i
  buffer della sessione crescono solo per sostituzione e vengono azzerati (`grow_by_replacement`), e
  `tests/alloc_free_voice.rs` lo verifica con un allocatore contatore, anche per pacchetti rifiutati.
- **Parsing difensivo dell'input remoto.** Il parser protobuf borrowing (`udp/borrowed.rs`) riproduce esattamente le
  regole di prost con test differenziali e un limite di ricorsione; la riparazione tollerante (`lenient.rs`) ha lo
  stesso limite; i confronti OCB2 sono a tempo costante e il testo in chiaro non autenticato viene azzerato.
- **Errori tipizzati e regole di tempo e trasporto senza I/O.** `SendError::Rejected` separa il rifiuto locale dalla
  rottura della connessione; `ConnectError` nomina la fase; `Timeouts`, `KeepAlive`, `TransportPolicy` e `ResyncRule`
  sono valori puri con l'istante come parametro, testati su orologio in pausa, e documentano la differenza con il
  client ufficiale con riferimenti puntuali al sorgente upstream.
