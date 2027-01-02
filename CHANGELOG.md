# Changelog

Tutte le modifiche rilevanti del progetto sono documentate in questo file.
Il formato si basa su [Keep a Changelog](https://keepachangelog.com/it-IT/1.1.0/) e il progetto adotta il [Versionamento Semantico](https://semver.org/lang/it/).

## [3.0.4]

### Corretto
- La `LogoutResponse` firmata nella query string (binding HTTP-Redirect, parametri `SigAlg` e `Signature`) viene ora verificata con i certificati di firma del metadata dell'IdP. Prima veniva rifiutata anche se corretta e l'utente restava collegato all'applicazione.
- Una richiesta al `RemoteSignOutPath` senza `SAMLResponse`, ad esempio se l'indirizzo viene aperto a mano, passa al middleware successivo invece di terminare con un errore 500.

## [3.0.3]

### Sicurezza
- La verifica delle firme dei messaggi ricevuti richiede ora un tempo proporzionale alla loro dimensione. Prima un messaggio con molte firme, costruito ad arte, impegnava la CPU per un tempo quadratico, prima ancora che la firma potesse essere rifiutata (denial of service). La verifica si ferma inoltre alla prima firma non valida.
- Il limite di 1 MiB sui messaggi SAML ricevuti, finora applicato al redirect binding, vale anche per il POST binding.
- Una `LogoutResponse` deve essere firmata: prima veniva accettata una risposta non firmata contenente una `Assertion` firmata.

## [3.0.2]

### Corretto
- Con `CacheIdpMetadata` attivo, il metadata dell'IdP in cache scade 24 ore dopo il download. Prima ogni login servito dalla cache riportava a zero la durata, quindi con almeno un login al giorno il metadata (con i certificati di firma) non veniva più riscaricato fino al riavvio dell'applicazione.
- Se al rinnovo il metadata dell'IdP non è scaricabile, non è leggibile o non contiene certificati di firma, con `CacheIdpMetadata` attivo si continua a usare la copia precedente e si riprova dopo un minuto, invece di far fallire i login. Il rinnovo ha un timeout di 10 secondi.
- Un metadata non leggibile o senza certificati di firma non viene più messo in cache.

## [3.0.1]

### Sicurezza
- La dimensione dei messaggi SAML del redirect binding, una volta decompressi, è limitata a 1 MiB: i messaggi vengono decompressi prima di qualsiasi validazione e una richiesta piccola poteva allocare molta memoria.

### Modificato
- Aggiornate le GitHub Actions alle ultime versioni major e rivista la policy di sicurezza (`SECURITY.md`).

## [3.0.0]

Nuova major, con modifiche non retrocompatibili. Le istruzioni per l'aggiornamento dalla 2.x alla 3.x sono nella sezione "Upgrade" del [README](README.md).

### Aggiunto
- Supporto a .NET 11, 10, 9 e 8 (rimossi i framework non più supportati).
- Progetto di test xUnit v3 (Microsoft.Testing.Platform) con i controlli di conformità del collaudo, eseguito in pipeline con soglia di coverage dell'80%.
- Opzioni per la verifica delle firme (`SignatureValidationOptions`).
- Pipeline di build, test, conformità (`spid-sp-test`) e pubblicazione NuGet da tag.

### Modificato
- Gestione centralizzata delle dipendenze (`Directory.Packages.props`) e soluzione in formato `.slnx`.
- Il cookie di stato è emesso con `HttpOnly`.

### Corretto
- Difetti emersi dai nuovi test (asserzioni senza `AttributeStatement`, controllo di `IssueInstant`) e rafforzamento della validazione delle firme. Il dettaglio è nella pull request di rilascio.
