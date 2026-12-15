# NetMon sonda

La sonda di netmon dentro Home Assistant, al posto del Raspberry Pi. È lo stesso programma della
sonda (`probe.py` e la pagina locale): fa i ping ai dispositivi di casa, legge il FRITZ!Box o il router
4G/5G ZTE o TP-Link, fa gli
speedtest e i controlli delle porte chiesti dalla pagina di stato (per i dispositivi scelti anche
quando il ping fallisce) e manda tutto al tuo server
NetMon. Avvisi, storico e pagina di stato restano sul server come sempre.

## Installazione

1. **Il token.** Nella pagina di stato del server: *Impostazioni → Sonde → Aggiungi una sonda*.
   Copia il token `sonda_…` (si vede una volta sola). Ogni sonda ha il suo token: se l'app prende il
   posto di un Raspberry Pi, vedi *Al posto di un Raspberry Pi* più sotto.
Da Home Assistant 2026.2 gli add-on si chiamano **app**: il menu è *Impostazioni → App*; nelle versioni
precedenti è *Impostazioni → Componenti aggiuntivi* (Add-on). Funziona allo stesso modo.

2. **Il repository.** In Home Assistant: *Impostazioni → App → Archivio delle app* → menu ⋮
   in alto a destra → *Repository* → incolla `https://github.com/ba1090/netmon-homeassistant` → *Aggiungi* e chiudi.
   Se **NetMon sonda** non compare subito, ricarica la pagina (oppure ⋮ → *Controlla aggiornamenti*).
3. **L'add-on.** Nell'archivio compare **NetMon sonda** → *Installa* (la prima volta Home Assistant
   costruisce il programma: qualche minuto).
4. **Configurazione** (scheda *Configurazione*):
   - **Server**: il dominio del server, per esempio `vm1.netmonhome.net`;
   - **Token della sonda**: quello del punto 1;
   - **Nome della sonda**: come comparirà nella pagina di stato.

   Salva, poi nella scheda *Informazioni* → *Avvia*. Lascia attivi *Avvia all'accensione* e
   *Watchdog*.
5. **La password della pagina locale.** Al primo avvio la trovi nella scheda *Registro*, nel
   riquadro «Password della pagina locale della sonda»: **salvala**. In alternativa scegline una
   nelle opzioni (*Password della pagina locale*, almeno 12 caratteri).

Dopo meno di un minuto la sonda è in linea nella pagina di stato.

## Dispositivi da controllare

Al primo avvio la sonda controlla solo il router (il gateway della rete di Home Assistant). Gli
altri dispositivi si aggiungono come per il Raspberry:

- dalla **pagina di stato** del server (*Stato rete › Monitor dispositivi*, pulsante **Modifica ▾** accanto al
  nome della sonda), oppure
- dalla **pagina locale** della sonda: pulsante *Apri interfaccia web* dell'add-on, oppure
  `http://IP-DI-HOME-ASSISTANT:8080` (anche `http://homeassistant.local:8080`). Chiede la password
  del punto 5. Da qui, nella sezione **Router**, si collegano anche il FRITZ!Box (e gli *Altri FRITZ!*) e i
  router 4G/5G ZTE e TP-Link.

### Router 4G/5G ZTE (facoltativo)

Se la casa va su Internet con un router ZTE con SIM (**MC7010**, MC801A e simili), la sonda ne legge
**segnale**, **traffico** e **consumo del mese** rispetto alla soglia. Home Assistant deve essere nella rete
del router. Nella pagina locale, sezione **Router** → *Router 4G/5G ZTE*: spunta *Collega il router ZTE*,
scrivi l'indirizzo (di solito `192.168.0.1`; sull'MC7010 Vodafone `192.168.254.1`), l'utente e la password
della pagina web del router, premi *Prova collegamento* e salva. L'utente serve sui firmware con più utenti,
come l'MC7010 Vodafone Italia (per esempio `Superuser` o `admin`, quello con cui entri nella pagina del
router); se la pagina del router chiede solo la password lascialo vuoto (la sonda prova anche `admin`).
Utente e password restano nella sonda, dentro Home Assistant, e non passano dal server; la sonda legge
soltanto, non cambia niente nel router.

Nella pagina di stato, in *Stato rete › Router* (insieme ai riquadri dei FRITZ!Box), compare il riquadro
**Router ZTE**: operatore, tipo di rete (5G SA,
5G NSA, 4G), tacche, RSRP, SINR, RSRQ e banda, velocità del momento e consumo del mese con la barra
rispetto alla soglia (quella del router o una in GB scelta in *Impostazioni → Notifiche*), con l'avviso
*[TRAFFICO]* quando la si raggiunge e quando la si supera. Molti router ZTE accettano un accesso alla volta:
un accesso della sonda scollegherebbe chi usa la pagina web del router. Quando la sonda si accorge che
qualcuno è entrato nella pagina del router, si fa da parte per 5 minuti: non rientra e il riquadro mostra gli
ultimi valori completi con la loro ora. Poi rientra da sola.

Quanto spesso la sonda legge il router lo scegli in *Impostazioni → Controlli → Router* (*Router ZTE: lettura
ogni*): 60 secondi di default, mai meno di 60. Ogni lettura è una sola richiesta, che dà segnale, stato, dati
del mese e i contatori del traffico. Se il router non risponde si ferma per 1 minuto, poi
2, 4… fino a 15; se il router chiude la sessione, al massimo un nuovo accesso ogni 5 minuti. La pagina web di
questi router è debole: interrogarla più spesso può bloccarla.

Nella *Dashboard* compaiono due riquadri in più: **Uso della linea** (download e upload del momento, media e
picco delle ultime 24 ore, dati del mese rispetto alla soglia e il grafico) e **Segnale** (RSRP e SINR di 5G e
4G con la banda e i grafici delle ultime 24 ore). In 5G NSA la parte 5G si attiva solo quando passa
traffico: a riposo compare *5G: inattivo* con l'ultima lettura e l'ora. Si nascondono da *Visualizza* e si spostano con *Ordine*.

### Router 4G/5G TP-Link (facoltativo)

Per un router TP-Link con SIM e pagina web cifrata (**Archer NX200-Outdoor** e simili) la sonda legge le stesse
cose dello ZTE: segnale 4G e 5G, traffico e consumo del mese. ZTE e TP-Link si possono collegare insieme, ognuno
con il suo riquadro, il suo storico e il suo avviso. Nella pagina locale, sezione **Router** → *Router 4G/5G
TP-Link*: spunta *Collega il router TP-Link*, scrivi l'indirizzo (di solito `192.168.254.1`) e la password della
pagina web del router, premi *Prova collegamento* e salva. L'utente di solito si lascia vuoto (la sonda usa
quello che chiede la pagina del router, `user` o `admin`).

Il router tiene un solo accesso alla volta, quindi la sonda entra, legge ed esce subito. Se qualcuno è nella
pagina web del router, la sonda aspetta 5 minuti prima di entrare (e scollegarlo) e intanto il riquadro mostra
gli ultimi valori completi con la loro ora. Il consumo del mese è un solo numero, download e upload insieme. Il
tempo di lettura si sceglie in *Impostazioni → Controlli → Router* (*Router TP-Link: lettura ogni*), almeno 60
secondi.

## Differenze rispetto al Raspberry

- **Aggiornamenti.** Arrivano come aggiornamenti dell'add-on in Home Assistant (*Impostazioni →
  Aggiornamenti*). La sonda dice al server di essere l'app di Home Assistant: gli aggiornamenti
  programmati dal pannello la saltano e *Stato sonda* mostra dove aggiornarla invece dei pulsanti.
  Dopo un aggiornamento o un riavvio dell'add-on, per 5 minuti la pagina di stato dice la sonda *in
  ripartenza* invece che in ritardo, e l'avviso «non comunica» non parte.
- **Riavvio e reti Wi-Fi**: li gestisce Home Assistant (*App → NetMon sonda → Riavvia*;
  *Impostazioni → Sistema → Rete*). Nella pagina locale non ci sono *Riavvia la sonda* e *Disinstalla
  sonda*: si disinstalla l'add-on.
- **Riavvio automatico e watchdog hardware**: sul Raspberry la sonda si riavvia da sola se per 30 minuti
  non raggiunge né il server né Internet, e il watchdog del chip la riavvia se il sistema si blocca.
  Nell'add-on no: riavviare la macchina vorrebbe dire riavviare tutto Home Assistant. In *Impostazioni →
  Controlli* della pagina di stato i campi del riavvio automatico sono spenti, e il riquadro *Watchdog
  hardware* dice che si gestisce da Home Assistant. Se la sonda si ferma, l'add-on la fa ripartire da solo
  dopo 10 secondi; tieni attivo *Watchdog* nella scheda *Informazioni* dell'add-on, così Home Assistant fa
  ripartire l'add-on se si blocca.
- **Server e token** si cambiano nelle opzioni dell'add-on (il comando *Indirizzo del server* della pagina di
  stato non vale per l'add-on: le opzioni lo rimetterebbero al riavvio). Il **nome** pure; un *Rinomina* fatto
  dalla pagina di stato resta finché non cambi il nome nelle opzioni.
- **Dati**: configurazione, misure non ancora inviate e password stanno nella cartella dell'add-on
  e restano tra un aggiornamento e l'altro (e nei backup di Home Assistant).

## Al posto di un Raspberry Pi

Il server accetta un token da un solo dispositivo. Se l'app prende il posto di un Raspberry Pi e usi
il suo token, il registro dell'app dice «Token già in uso da un'altra sonda»: nella pagina di stato
compare un riquadro giallo, premi **Usa il nuovo dispositivo**. Lo stesso dopo aver ripristinato un
backup di Home Assistant su un'altra macchina. Se invece il Raspberry resta acceso, crea una sonda
nuova (*Aggiungi una sonda*) e usa il suo token.

## Porta della pagina locale

La pagina locale usa la porta 8080 di Home Assistant. Se è già occupata da un altro add-on,
scegline un'altra nelle opzioni (*Porta della pagina locale*) e riavvia l'add-on; il pulsante
*Apri interfaccia web* punta sempre alla 8080, quindi apri la pagina a mano con la porta nuova.

## Problemi

- **La sonda non compare in linea**: guarda la scheda *Registro*. «Manca l'indirizzo del server o il
  token» vuol dire opzioni vuote; «Invio al server fallito» con *401* vuol dire token sbagliato (creane
  uno nuovo dalla pagina di stato e incollalo nelle opzioni).
- **«Token già in uso da un'altra sonda»** nel registro: vedi *Al posto di un Raspberry Pi*.
- **Password della pagina locale persa**: scrivine una nuova nelle opzioni e riavvia l'add-on.
