# Backend Apps Script: deploy automatico

Ogni modifica a `apps-script/*.gs`, `apps-script/*.html` o `apps-script/appsscript.json` che arriva su `main` viene pubblicata da sola sulla web app esistente. L'URL `/exec` non cambia.

Flusso di una modifica: branch → pull request → merge su `main` → controllo di sintassi → `clasp push` → nuova versione sulla distribuzione esistente → verifica che la web app risponda.

## Configurazione (una sola volta, circa 15 minuti)

**1. Abilita l'API di Apps Script**
Apri https://script.google.com/home/usersettings e attiva "Google Apps Script API".

**2. Installa gli strumenti sul PC**
Installa Node.js (versione LTS), poi da un terminale:

```
npm install -g @google/clasp@2.4.2
clasp login
```

Accedi con l'account Google proprietario del progetto Apps Script. Il comando crea il file `.clasprc.json` nella cartella personale (Windows: `C:\Users\<nome>\.clasprc.json`).

**3. Scarica lo stato attuale del backend**
Il progetto in produzione è la fonte di verità: parti da lì, non da vecchie copie.

```
mkdir backend && cd backend
clasp clone <SCRIPT_ID>
```

`SCRIPT_ID` si trova in Apps Script → Impostazioni progetto → ID script. Otterrai `Code.gs`, `print_template.html` e `appsscript.json`.

**4. Controlla i file prima di caricarli (importante)**
Il repository è PUBBLICO. Apri `Code.gs` e verifica che non contenga nessuna chiave, password o segreto scritto nel codice (per esempio una vecchia funzione `setupSecrets` con i valori). I segreti devono stare solo nelle Proprietà script di Apps Script. Il workflow si rifiuta comunque di pubblicare se trova `setProperty('...')` con i nomi dei segreti noti.

**5. Carica i file nel repository**
Su GitHub: cartella `apps-script` → Add file → Upload files → carica `Code.gs`, `print_template.html` e `appsscript.json` (non `.clasp.json`) → Commit su un nuovo branch e apri la pull request.
Non fare il merge finché il punto 6 non è completo.

**6. Aggiungi i segreti su GitHub**
Settings → Secrets and variables → Actions:

| Tipo | Nome | Valore |
|---|---|---|
| Secret | `CLASPRC_JSON` | contenuto completo del file `.clasprc.json` |
| Secret | `SCRIPT_ID` | ID script (punto 3) |
| Secret | `DEPLOYMENT_ID` | ID della distribuzione web app: è la parte tra `/s/` e `/exec` nell'URL della web app |
| Variable | `WEBAPP_URL` | URL completo della web app, che termina con `/exec` |

Non incollare mai questi valori in chat.

**7. Primo deploy**
Fai il merge della pull request del punto 5. In Actions vedrai "Deploy Apps Script": se tutti i passaggi hanno la spunta verde, il backend è stato aggiornato.

## Sicurezza

- `CLASPRC_JSON` dà accesso al tuo account Google per Apps Script e Drive: trattalo come una password. Se pensi che sia trapelato, revoca l'accesso da https://myaccount.google.com/permissions e rifai `clasp login`.
- I segreti di GitHub non sono disponibili nelle pull request da fork. Resta comunque vero che chi ha accesso in scrittura al repository può modificare il workflow: dai accesso solo a persone fidate.
- Facoltativo: in Settings → Environments → `production` aggiungi te stesso come "Required reviewer". Ogni deploy aspetterà un tuo clic di approvazione.

## Annullare un aggiornamento

Su GitHub apri la pull request che ha causato il problema e usa **Revert**: crea una nuova pull request con la modifica opposta. Facendone il merge, il backend torna alla versione precedente.

## Cose da sapere

- `clasp push` sostituisce tutto il contenuto del progetto con i file della cartella: se un file esiste solo su Apps Script (per esempio `print_template.html`) e non nel repository, viene eliminato. Per questo il workflow si ferma se mancano `Code.gs`, `appsscript.json` o `print_template.html`.
- Le Proprietà script (chiavi, segreti) non vengono toccate dal deploy.
- Le impostazioni della web app ("Esegui come", "Chi ha accesso") stanno in `appsscript.json`: tienilo nel repository.
- Se aggiungi un nuovo file `.gs` o `.html`, mettilo in `apps-script/`.

## Dati del cliente: cancellati a fine installazione

Decisione del 23 dicembre 2026. La riga dell'intervento resta nel foglio solo finché serve.

- **Installazione finita:** la fase 3 della chiavetta avvisa il backend (`complete_job`) subito prima dell'ultimo riavvio, quando il PC ha ancora rete e chiave. Se il report è già stampato la riga viene eliminata subito. Se non lo è, resta segnata in `JOB_DONE_AT` e viene eliminata appena il demone conferma la stampa.
- **Stampa confermata:** `PRINT_REQUIRES_CONFIRMATION` è `true`. Un lavoro risulta `PRINTED` solo dopo la conferma del demone; se la stampa fallisce viene riproposto dopo 5 minuti. Tutte le versioni del demone dalla v2026.12.06.1349 mandano la conferma. La conferma dice che il report è arrivato alla stampante, non che il foglio sia uscito bene.
- **Chiavette non ancora aggiornate:** vale come fine lavoro l'esito `OK` o `ISSUES` dei log che mandano già.
- **Consegna sospesa** (antivirus da togliere, account da verificare): la riga resta. Il backend dà al PC un codice che permette solo di eliminare quella riga; lo usa la pulizia finale all'accesso successivo.
- **Lavori mai conclusi:** eliminati dopo 7 giorni senza attività (`UNFINISHED_JOB_RETENTION_DAYS`). Parte solo con `JOB_EXPIRY_ENABLED` = `true` nelle Proprietà script. **Attenzione:** la prima notte elimina anche tutti i record più vecchi già presenti nel foglio. Serve la pulizia automatica attiva (menu **AvvioPC Tools → Attiva pulizia automatica dati**).
- **Dopo la cancellazione** non esiste più il ripristino automatico: un PC che torna si registra di nuovo, copiando i dati dal report del cliente.
- **Che cosa resta:** seriale in AUDIT_LOG e nei log della chiavetta su Drive (90 giorni, senza nome, email e password) e la cronologia versioni del foglio Google, dove i campi del cliente sono cifrati.

## Password Microsoft del cliente: cancellata dopo 30 giorni

Regola precedente: riguarda solo i record rimasti nel foglio finché `JOB_EXPIRY_ENABLED` non è attivo.

Decisione del 6 dicembre 2026. La password dell'account Microsoft del cliente resta nel database solo per 30 giorni dall'ultima volta che è stata salvata. Poi la pulizia notturna la sostituisce con `purged:<data>`. Il resto del record resta 24 mesi.

- La cancellazione parte solo quando nelle Proprietà script c'è `MS_PASSWORD_PURGE_ENABLED` = `true`. Attivala solo quando la versione della chiavetta che gestisce la password cancellata è in tutti i negozi.
- Il provisioning restituisce `msa_password_status`: `present`, `empty` oppure `purged`. Con `purged` la chiavetta mostra un avviso bloccante: il commesso inserisce la password avuta dal cliente oppure prosegue solo con l'account locale.
- La web app avvisa a "Prepara ripristino" e permette di reinserire la password con "Modifica i dati". Una password reinserita riparte da 30 giorni.
- La colonna `MS_PASSWORD_SET_AT` del foglio AVVIOPC_DATA registra quando è stata salvata. Si crea da sola.

## Chiave del demone di stampa: una per negozio

Ogni negozio ha una chiave del demone diversa, che apre solo la propria coda di stampa. Con il `config.json` di un PC di stampa non si leggono più i report degli altri negozi.

- **Modo consigliato: codice di abbinamento.** Un operatore del negozio entra nella web app, apre le impostazioni operatore e tocca **Collega demone di stampa**. Compare un codice di 6 cifre, valido 10 minuti e usabile una sola volta. Sul PC di stampa, nel menu del demone (icona vicino all'orologio) → **Impostazioni**, si scrive il codice in **Codice di abbinamento** e si preme *Salva e Chiudi*. Il demone riceve da solo l'ID del negozio e la sua chiave: la chiave non passa mai da chat, email o telefono. Il negozio è quello dell'operatore che ha generato il codice. Ogni codice creato e ogni abbinamento lasciano una riga in AUDIT_LOG (`daemon_pairing_code`, `pair_daemon`).
- Un demone appena installato senza chiave apre da solo la finestra delle impostazioni e chiede il codice.
- In alternativa la chiave di un negozio si legge dal foglio: menu **AvvioPC Tools → Genera chiave demone per negozio**, poi si scrive l'ID del negozio (lo stesso `store_id` del `config.json`), e va nel campo `daemon_key` del demone (procedura guidata di installazione oppure `config.json` e riavvio del demone). Non serve nessuna proprietà da creare a mano: la chiave madre `PRINT_DAEMON_MASTER_KEY` nasce da sola la prima volta.
- Nel frattempo la vecchia chiave uguale per tutti (`PRINT_DAEMON_KEY`) continua a funzionare. Ogni negozio che la usa ancora lascia una riga `LEGACY_KEY` al giorno in AUDIT_LOG.
- Quando in AUDIT_LOG non compaiono più righe `LEGACY_KEY` per qualche giorno, aggiungi nelle Proprietà script `PRINT_DAEMON_LEGACY_KEY_ALLOWED` = `false`. Da quel momento la vecchia chiave non apre più nulla.
- Per cambiare tutte le chiavi dei negozi (per esempio se una è finita in mani sbagliate), cancella `PRINT_DAEMON_MASTER_KEY` dalle Proprietà script: al primo accesso ne nasce una nuova e tutti i demoni vanno aggiornati.

## Allarmi e limiti contro gli abusi

- **AUDIT_LOG resta 90 giorni** (prima 7). In caso di violazione il Garante va avvisato entro 72 ore e bisogna sapere quali clienti sono coinvolti.
- **Allarmi su ntfy.** Aggiungi nelle Proprietà script `NTFY_TOPIC` con il nome del tuo argomento ntfy (lo stesso che usi sul PC, solo lettere, cifre, `-` e `_`). Senza questa proprietà non parte nessun allarme. Gli allarmi non contengono dati dei clienti e arrivano al massimo una volta per finestra di tempo:
  - più di 20 PIN sbagliati in un'ora su tutti gli operatori;
  - un operatore con 15 PIN sbagliati in 6 ore (il suo accesso resta bloccato fino a 6 ore);
  - log della chiavetta rifiutati per troppi caricamenti nella giornata.
- **Elenco operatori nella schermata di accesso:** mostra solo nome e iniziale del cognome ("Mario R."). L'elenco è leggibile da chiunque abbia la chiave pubblica della web app, quindi niente cognomi completi.
- **Log della chiavetta:** al massimo 50 MB al giorno in tutto, 5 caricamenti al giorno per seriale (la VM di test è esclusa) e 10 al giorno per seriali che non sono nel foglio. Un caricamento rifiutato non ferma mai l'installazione del PC.

## Chiave della chiavetta: una per negozio

La chiave condivisa `POWERSHELL_API_KEY` sta dentro il pacchetto ppkg, che si scarica da un link pubblico. Con quella chiave e il seriale di un PC abilitato si leggono le credenziali del cliente. Per questo ogni chiavetta riceve una chiave del proprio negozio e ottiene solo i PC registrati da quel negozio.

- **Abbinamento:** un operatore tocca **Collega demone di stampa o chiavetta** nelle impostazioni operatore della web app e scrive il codice di 6 cifre in AvvioPC Pro USB Maker quando lo chiede. Il creatore della chiavetta scambia il codice (`pair_stick`) con ID del negozio e chiave, e li scrive in `AvvioPC_Negozio.ini` nella radice della chiavetta. Ogni abbinamento lascia una riga `pair_stick` in AUDIT_LOG.
- **Sul PC:** la fase 0 cerca `AvvioPC_Negozio.ini` sulle chiavette collegate e lo copia in `C:\ProgramData\AvvioPC\`, dove lo trovano le fasi successive. La pulizia finale lo cancella con il resto della cartella.
- **Consegna solo al proprio negozio:** se la chiavetta di un negozio chiede un PC registrato da un altro negozio, il backend risponde come per un seriale sconosciuto, scrive `STORE_MISMATCH` in AUDIT_LOG e manda un allarme ntfy (se `NTFY_TOPIC` c'è). Un PC portato da un negozio all'altro va registrato di nuovo o preparato con la chiavetta del negozio che l'ha registrato.
- **Periodo di passaggio:** la vecchia chiave continua a funzionare. Ogni giorno in cui viene usata compare una riga `LEGACY_KEY` (azioni `provisioning` e `upload_logs`). Quando tutte le chiavette sono rifatte con il nuovo USB Maker e non compaiono più righe `LEGACY_KEY` per qualche giorno, aggiungi nelle Proprietà script `POWERSHELL_LEGACY_KEY_ALLOWED` = `false`. Poi cambia comunque `POWERSHELL_API_KEY`.
- **A mano** (VM di test, chiavetta fatta senza USB Maker): menu **AvvioPC Tools → Genera chiave chiavetta per negozio**.
- **Revoca:** cancellare `STICK_MASTER_KEY` dalle Proprietà script invalida le chiavi di tutte le chiavette; ne nasce una nuova al primo uso e le chiavette vanno riabbinate.
