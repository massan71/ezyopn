<img src="ezyopn/web/icon-180.png" width="90" alt="Icona di EzyOpn">

# EzyOpn

[![CI](https://github.com/massan71/ezyopn/actions/workflows/ci.yml/badge.svg)](https://github.com/massan71/ezyopn/actions/workflows/ci.yml)

[English](README.md) · Italiano

Un'app semplice per vedere, governare e difendere la tua rete con [OPNsense](https://opnsense.org), dal telefono o dal PC.

<p align="center"><img src="docs/computer.png" width="680" alt="EzyOpn sul computer, con il menu verticale a sinistra"></p>

<table>
<tr>
<td align="center" valign="top"><img src="docs/home.png" width="220" alt="Home con traffico, riepilogo e avvisi"><br><b>Home</b></td>
<td align="center" valign="top"><img src="docs/dispositivi.png" width="220" alt="Elenco dei dispositivi con rete, indirizzo e stato"><br><b>Dispositivi</b></td>
<td align="center" valign="top"><img src="docs/pausa.png" width="220" alt="Scheda di un dispositivo con Internet in pausa"><br><b>Pausa Internet</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/ettore.png" width="220" alt="Ettore propone una regola a partire da una frase"><br><b>Ettore</b></td>
<td align="center" valign="top"><img src="docs/regola-nuova.png" width="220" alt="Riepilogo di una regola prima di applicarla"><br><b>Procedura guidata</b></td>
<td align="center" valign="top"><img src="docs/regole.png" width="220" alt="Una regola in prova che attende la conferma"><br><b>Regola in prova</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/persone.png" width="220" alt="Gruppi con pausa a un tocco e tempo usato oggi"><br><b>Persone e gruppi</b></td>
<td align="center" valign="top"><img src="docs/traffico.png" width="220" alt="Traffico delle ultime 24 ore per dispositivo"><br><b>Traffico</b></td>
<td align="center" valign="top"><img src="docs/filtri.png" width="220" alt="Interruttori dei filtri per categoria"><br><b>Filtri</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/trappola.png" width="220" alt="La trappola, con i visitatori degli ultimi sette giorni"><br><b>Trappola</b></td>
<td align="center" valign="top"><img src="docs/accessi.png" width="220" alt="Chi è entrato in OPNsense e cosa è stato cambiato a mano"><br><b>Accessi a OPNsense</b></td>
<td align="center" valign="top"><img src="docs/sicurezza.png" width="220" alt="Controlli di sicurezza, con cosa sistemare prima"><br><b>Controlli</b></td>
</tr>
</table>

<sub>Schermate con dati inventati.</sub>

**Vedere**

- **Dispositivi e traffico:** chi è in rete, quanti dati scambia ogni ora e verso dove, con i grafici della velocità in uso e del traffico per dispositivo.
- **Statistiche:** richieste DNS e quante ne fermano i filtri, blocchi del firewall per motivo, dispositivo e porta ([schermata](docs/statistiche.png)).
- **Siti visitati:** quali siti chiede ogni dispositivo, con «Blocca» e «Consenti» accanto; spento finché non lo accendi ([schermata](docs/siti.png)).
- **Stato:** una riga per ogni funzione, attiva, spenta o ferma, con il motivo e come sistemarla ([schermata](docs/stato.png)). Avvisa se qualcosa resta fermo.
- **Copia di sicurezza:** ogni notte e prima di ogni aggiornamento, cifrata con una frase che conosci solo tu.
- **Avvisi sui siti:** ti avvisa se un dispositivo chiede siti per adulti, scommesse, pirateria o altri elenchi, anche tuoi. Dall'avviso blocchi il sito o l'intero elenco ([schermata](docs/avvisi-siti.png)).
- **Segnali di ntopng:** con il plugin facoltativo, avvisa di malware noti, dati nascosti nel DNS, siti dai nomi casuali, e propone di bloccare il sito o l'indirizzo. I segnali incerti, che in una casa sono quasi sempre falsi allarmi, restano nello storico e avvisano solo se il dispositivo ne ha dato anche uno serio.
- **Allarmi:** dispositivi nuovi, una telecamera che invia molto più del solito, posti mai visti, orari insoliti, contatti a intervalli regolari, collegamenti aperti per ore, DNS esterni, porte aperte, limite dati, interruzioni ([schermata](docs/allarmi.png)).
- **Linea Internet:** ritardo, perdite, storico delle interruzioni e prova di velocità ([schermata](docs/linea.png)).
- **Mappa dal vivo:** il mondo con i collegamenti aperti in blu e quelli fermati in arancione, mentre succedono. Tocchi un paese e vedi chi ci sta parlando. Gli indirizzi si localizzano in casa, con l'[elenco libero](https://github.com/sapics/ip-location-db) dei paesi scaricato intero la prima volta che la apri ([schermata](docs/mappa.png)).
- **Dove va il traffico:** le destinazioni di ogni dispositivo, con porta e quantità, anche solo quelle in uscita.
- **Intoccabile e Bittorrent OK:** due interruttori per dispositivo. Il primo impedisce di fermarlo per sbaglio, il secondo toglie i falsi allarmi di chi usa BitTorrent.
- **Wi-Fi e switch Omada:** dove si trova ogni dispositivo, con che segnale, e un avviso se un access point o uno switch non è raggiungibile.
- **Telefono:** se hai un FRITZ!Box, dice se ogni numero è operativo e avvisa quando cade e quando torna.

**Governare**

- **Pausa e blocco:** togli Internet a un dispositivo per un'ora, o bloccalo del tutto.
- **Persone e gruppi:** pausa con un tocco, orari e tempo massimo al giorno.
- **Modalità:** Notte, Ospiti e Vacanza, a mano o a orari.
- **Quarantena:** chi arriva resta isolato finché non lo accetti.
- **Filtri:** pubblicità, siti pericolosi, social, giochi, video, adulti, scommesse. Per tutta la casa o per gruppo.
- **Paesi:** blocca i collegamenti di tutta la casa verso i paesi che scegli, con dispositivi esclusi, due minuti di prova e grafici per paese.
- **Regole:** una procedura guidata in cinque passi. Ogni regola parte in prova e si spegne da sola se non la confermi. EzyOpn segnala quelle inutili o in conflitto.
- **Entrare da fuori con Tailscale:** accendi, colleghi l'account e scegli le reti dall'app, senza aprire porte. Usa il plugin `os-tailscale` di OPNsense ([schermata](docs/vpn.png)).
- **Console di OPNsense:** un terminale SSH nell'app, facoltativo e solo dalla rete di casa.
- **Uscire da una VPN:** con il plugin facoltativo scegli provider, paese e dispositivi, o tutta la casa, senza lasciare l'app. Se la VPN cade, nessuno esce dalla linea normale. In alternativa usi una VPN già configurata in OPNsense.

**Difendere**

- **Protezione:** blocca indirizzi pericolosi noti, con gli elenchi di [Red Pill](https://github.com/massan71/breach-monitor) e altri e con CrowdSec. Avvisa se un dispositivo fa scansioni, e legge gli avvisi di Suricata su malware e falle note. Puoi bloccare a mano un indirizzo o una rete intera.
- **Controlli:** porte aperte da Internet, dispositivi esposti, aggiornamenti di OPNsense, e cosa sistemare prima.
- **[Trappola](#plugin-trappola), facoltativa:** un finto Windows Server con IIS, un server MCP e un modello AI, chiusi in un container che non può aprire collegamenti. Scopre chi curiosa in casa e, se la apri verso Internet, chi attacca da fuori. Riconosce gli agenti AI da come si comportano e dalle firme pubbliche di [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections), aggiornate ogni giorno.
- **Difese da rivedere:** EzyOpn suggerisce di bloccare le reti da cui arrivano più attaccanti, spiega perché e aspetta la tua decisione. Anche Claude può proporre un blocco.
- **Scudo:** blocca da solo, per un tempo limitato, chi attacca la trappola. Spento finché non lo accendi.
- **Chi sono:** il nome dietro l'indirizzo di ogni attaccante, se VirusTotal lo conosce già, e se lo stesso programma è arrivato da altri indirizzi.
- **[MISP](#misp), facoltativo:** chi attacca la trappola diventa un evento nel tuo MISP, e gli indirizzi che segnala si confrontano con il registro in Splunk.
- **Lista nera, facoltativa:** gli indirizzi di chi attacca, pubblicati per Red Pill e per il firewall di chiunque.
- **[Impostori](#impostori):** un avviso se qualcuno in casa finge di essere il router, un server DHCP o un altro dispositivo.
- **[Accessi a OPNsense](#accessi-a-opnsense):** chi entra nel firewall e cosa cambia senza EzyOpn, con un avviso per chi entra da un dispositivo nuovo o da Internet.
- **[Visto da Internet](#visto-da-internet-password-rubate-apparecchi-senza-più-aggiornamenti):** le porte che Shodan conosce sul tuo indirizzo, e quelle che non hai aperto tu.
- **Apparecchi senza più aggiornamenti:** quali non ricevono più correzioni di sicurezza, e quali modelli hanno falle già usate negli attacchi.
- **Attacco confermato:** un avviso se un dispositivo di casa cerca un indirizzo che serve a verificare se un attacco è riuscito.
- **Scansione della rete:** porte aperte e servizi di tutti i dispositivi, con un avviso quando ne compare una nuova.
- **Controllo di sicurezza** di un dispositivo con Nuclei: falle note e password di fabbrica, facoltativo.
- **[Verifica in due passaggi](#verifica-in-due-passaggi)** per l'app e la console di OPNsense, e un controllo che la tua password non sia tra quelle rubate.

**Collegare**

- **Ettore:** il copilota, con l'API di Ollama. Risponde alle tue domande sulla rete e prepara le regole. Da solo non scrive nulla.
- **Riconoscimento** del tipo di dispositivo con Fingerbank, facoltativo.
- **DNS cifrato** con il fornitore che scegli, anche per chi ha impostato un altro DNS.
- **IP fisso** ai dispositivi e **aggiornamento di OPNsense** con punto di ripristino.
- **Linea fluida** anche durante i download, **linea lenta** al posto della pausa, **accesso d'emergenza** e **ricerca sicura**.
- **Plugin facoltativo: registro degli eventi**, con ricerca per parola, nome, indirizzo e periodo: blocchi, allarmi e modifiche degli ultimi mesi. Leggero con VictoriaLogs, o completo con [Splunk](#plugin-registro-degli-eventi-in-splunk): mappa degli attacchi, schede di attaccanti e dispositivi, avvisi pronti che arrivano sul telefono, una guida con dieci esercizi.
- **Plugin facoltativo: app usate** da ogni dispositivo e persona ([schermata](docs/app.png)).
- **Notifiche** sul telefono con ntfy, **Home Assistant e Alexa**, **Claude** tramite MCP, **SIEM** in ECS, CEF o syslog.

Appena installato legge soltanto. Tutto ciò che modifica la rete si attiva a parte. Usa l'API ufficiale e la libreria standard di Python, senza altre dipendenze.

> In uso su un sistema vero con OPNsense 26.7: installazione, app, pausa, regole, traffico, linea, filtri DNS, siti visitati, blocco dei paesi, elenchi di indirizzi pericolosi, Suricata, plugin ntopng, CrowdSec, Fingerbank, DNS cifrato, linea telefonica dal FRITZ!Box, lettura da Omada, notifiche, Ettore, Tailscale, plugin VPN, trappola e scudo, controlli su VirusTotal, lista nera per Red Pill, collegamento con MISP, accessi a OPNsense, ascolto degli impostori, registro in Splunk con gli avvisi sul telefono, copia di sicurezza e collegamento con Claude. Provati per ora solo con sistemi simulati: impostori veri, risposte di Shodan e Pwned Passwords, verifica in due passaggi con un telefono vero, confronto degli indirizzi di MISP in Splunk, elenchi pronti, comandi di Omada, IP fissi, aggiornamento di OPNsense, ricerca sicura, accesso d'emergenza, linea fluida e lenta, orologio di casa, scansione della rete, elenchi con indirizzi e nelle regole, gruppi, modalità, quarantena, VPN per dispositivo, segnalazioni a VirusTotal, controllo dei dispositivi con Nuclei, indagini con Claude, Home Assistant e tunnel Cloudflare. Se qualcosa non va, apri una segnalazione.

EzyOpn è un progetto indipendente, non affiliato a OPNsense o Deciso.

## 1. Prepara OPNsense

In System > Access > Users crea l'utente `ezyopn` con questi soli permessi:

- `Diagnostics: ARP Table`
- `Lobby: Dashboard`
- `System: Deny config write`

Poi genera per lui una chiave API: scarichi un file con `key` e `secret`.

## 2. Installa su Proxmox

Nella shell del nodo Proxmox incolla:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)"
```

Lo script crea un LXC Debian non privilegiato (1 core, 512 MB, 4 GB), installa EzyOpn e ti guida nella configurazione: indirizzo di OPNsense, chiave, SIEM e password dell'app. Come sempre con gli script dalla rete, [leggilo](proxmox.sh) prima di eseguirlo.

Per accettare tutti i valori proposti senza domande aggiungi ` -- auto` in fondo al comando: usa `vmbr0` in DHCP e lascia la configurazione a dopo.

Se OPNsense non è ancora pronto, rispondi `later`: il container resta installato e completi la configurazione più tardi.

Il container deve avere un indirizzo che non cambia: scegli un IP fisso, oppure riserva quello assegnato dal DHCP.

## 3. Attiva i log

In OPNsense, System > Settings > Logging > Remote, aggiungi una destinazione: trasporto UDP(4), applicazione `filterlog`, IP del container, porta 5514. I blocchi compaiono solo per le regole che hanno il log attivo.

## 4. Apri l'app

Vai su `https://IP-DEL-CONTAINER:8787`. Il browser avvisa perché il certificato è autofirmato: puoi usarne uno tuo cambiando `cert_file` e `key_file`. Non aprire questa porta verso Internet.

Se il container sta in una rete raggiungibile solo da Proxmox, apri un tunnel dal PC e usa `https://localhost:8787`:

```bash
ssh -L 8787:IP-DEL-CONTAINER:8787 root@IP-DI-PROXMOX
```

L'app parte in inglese. Per l'italiano: Settings, Language, Italiano. La scelta vale anche per notifiche, Ettore, Claude e riga di comando (`ezyopn --lang it`).

## 5. Attiva pausa, blocco e regole

In OPNsense modifica l'utente `ezyopn`: togli `System: Deny config write` e aggiungi `Firewall: Rules`, `Firewall: Alias: Edit` e `Diagnostics: Show States`. Poi, dal nodo Proxmox:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-control
```

Come si comporta:

- Tocca solo ciò che crea: regole con descrizione `EzyOpn: …` ed elenchi `ezyopn_…`. La sua chiave però può modificare tutte le regole: proteggi il container.
- Una regola nuova resta in prova due minuti. Se ti chiude fuori e non la confermi, si spegne da sola.
- Rifiuta le regole che bloccherebbero OPNsense o EzyOpn stesso.
- Riconosce i dispositivi dal MAC. Un telefono con MAC casuale può sfuggire se lo cambia.
- Il traffico tra dispositivi della stessa rete non passa da OPNsense e non si può bloccare da qui.
- Orari e scadenze li gestisce EzyOpn: se il container è spento, le regole restano come sono.
- Mettendo in pausa si chiudono i collegamenti IPv4 aperti; quelli IPv6 già aperti possono durare ancora un po'.
- I siti si bloccano per indirizzo: con social e video il blocco è parziale.

Ogni modifica resta anche nello storico di OPNsense, System > Configuration > History. Per togliere tutto: `ezyopn --disable-control`.

## 6. Attiva Ettore

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-ai
```

Funziona con Ollama sulla tua rete (sul suo computer imposta `OLLAMA_HOST=0.0.0.0`) o con il servizio online `https://ollama.com` e una chiave. Riceve nomi, IP e produttori dei dispositivi, blocchi, allarmi e regole; mai MAC, chiavi o password. Con il servizio online questi dati escono di casa.

Ettore può solo proporre. Ogni proposta passa dagli stessi controlli della procedura guidata e la applichi tu. Può comunque sbagliare, soprattutto con modelli piccoli: leggi sempre il riepilogo.

### Indagini con Claude, facoltative

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-claude
```

Aggiunge il pulsante **Indaga** agli avvisi ([schermata](docs/indagine.png)). Claude legge ciò che la rete ha registrato su quel dispositivo, dice se l'avviso è innocuo, da verificare o serio, spiega perché e propone cosa fare. Le proposte di blocco valgono solo per siti e indirizzi presenti nei dati, e le applichi tu.

- **Dati:** ad Anthropic vanno avviso, eventi di protezione, volumi di traffico, IP, produttore e problemi noti del dispositivo. I nomi di persone e dispositivi diventano sigle. MAC, registro dei siti e app usate non partono.
- **Chiave:** si scrive nell'app, pagina Claude, oppure con il comando qui sopra. L'app la verifica e la salva in un file che legge solo il servizio: non si rilegge e non va in copie di sicurezza o registri. Si cambia solo dalla rete di casa o dalla VPN, con https e password. Quella data con il comando sta invece tra i segreti del container, che le copie di sicurezza cifrate comprendono.
- **Costo:** serve una chiave API di [platform.claude.com](https://platform.claude.com), a consumo. Stima per indagine, con i prezzi di dicembre 2026: meno di 1 centesimo di dollaro con Haiku 5.5, 5-11 con Sonnet 5.6, 9-22 con Opus 5.6, 18-44 con Fable 5.2. L'app mostra la stima prima e il costo dopo, e si ferma al tetto mensile che scegli.
- **Quando:** solo se premi il pulsante. Se hai anche Ollama, le domande a Ettore restano a lui. Senza Claude, le indagini le fa Ollama.

**Sentinella.** Si accende dalla pagina Claude e poi lavora da sola: fa una ronda ogni 6, 12 o 24 ore e quando arriva un avviso che conta. Claude sceglie cosa leggere, poi scrive un rapporto; la notifica arriva solo se c'è qualcosa di nuovo da verificare. Scrive anche il riepilogo del mattino, se ne hai scelto l'ora in Impostazioni: riusa una ronda delle ultime due ore, oppure fa a quell'ora quella regolare.

- **Proposte:** blocco di un indirizzo, pausa o isolamento di un dispositivo. Nessuna si applica senza la tua approvazione; se ne rifiuti una, non la ripete per sette giorni.
- **Dati:** i nomi di persone e dispositivi diventano sigle; MAC, siti visitati e avvisi sui siti non escono.
- **Costo:** usa al massimo l'80% del tetto mensile, con almeno mezz'ora tra due ronde automatiche e non più di 12 al giorno. La pagina mostra il costo di ogni ronda.

### Verifica con VirusTotal, facoltativa

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-virustotal
```

Aggiunge il pulsante **Verifica su VirusTotal** agli avvisi che riguardano un indirizzo o un sito: dice quanti motori lo considerano pericoloso. Nella pagina Protezione puoi verificare qualsiasi indirizzo e accendere il controllo automatico, che all'inizio è spento: verifica gli avvisi di protezione e i segnali incerti di ntopng, e trasforma questi ultimi in un allarme se almeno tre motori li confermano.

- **Dati:** a VirusTotal va solo l'indirizzo o il nome del sito, mai il dispositivo. Non partono file, né gli avvisi sui siti. Con il controllo automatico possono partire nomi di siti contattati in casa, se hanno generato un segnale.
- **Limiti:** serve una chiave gratuita, solo per uso personale. Il piano gratuito concede 4 ricerche al minuto e 500 al giorno: EzyOpn da solo ne usa al massimo 2 al minuto e 300 al giorno, e conserva ogni risposta per un giorno.
- **Giudizio:** «nessuna segnalazione» non vuol dire sicuro, e uno o due motori sono spesso un errore. EzyOpn non blocca nulla da solo.

## 7. Le altre funzioni

Usano i permessi già dati per le regole, più questi, facoltativi:

| Permesso per l'utente `ezyopn` | A cosa serve |
| --- | --- |
| `Services: Unbound` | Filtri, statistiche DNS e registro dei siti |
| `Firewall: NAT: Destination NAT` | Vedere le porte inoltrate, in Sicurezza. Con il plugin VPN, mandare nel tunnel anche le richieste DNS |
| `Services: Intrusion Detection` | Accendere Suricata e leggerne gli avvisi, in Protezione |
| `Tailscale` (compare dopo aver installato `os-tailscale`) | Gestire Tailscale, in VPN |
| `System: Gateways` | Il plugin VPN: creare il suo gateway |
| `Interfaces: Assign network ports` | Il plugin VPN: assegnare la sua scheda. Serve solo per installarlo e per toglierlo, poi conviene levarlo |
| `Diagnostics: NDP Table` | Contare anche il traffico IPv6 |

OPNsense non ha permessi di sola lettura per queste pagine: ognuno dà anche la possibilità di modificarle. Se ne manca uno, l'app lo dice e il resto funziona.

**Persone, modalità, quarantena.** Orari, limiti e modalità li applica EzyOpn. Il tempo al giorno è una stima: conta i mezzi minuti in cui un dispositivo scambia almeno 150 kB, anche in sottofondo. Con la quarantena un dispositivo nuovo può usare la rete per qualche decina di secondi prima di essere isolato, e verso la propria rete locale non è mai isolato.

**Filtri.** Usano gli elenchi di Unbound e valgono solo per chi usa il DNS di OPNsense. Giochi e video sono elenchi brevi di EzyOpn. I filtri di un gruppo seguono gli indirizzi IPv4 dei suoi dispositivi: chi chiede il DNS in IPv6 riceve solo quelli di tutta la casa.

**Siti visitati.** Il registro legge le statistiche di Unbound: si accendono in OPNsense, Reporting, Unbound DNS. È spento all'inizio, dura tre giorni (o uno, o sette) e si cancella quando lo spegni. Non va a Ettore, a Claude o al SIEM; i siti che scegli di bloccare o consentire compaiono invece nella cronologia delle modifiche. OPNsense conserva per conto suo le richieste per sette giorni. Mostra i nomi chiesti al DNS, non le pagine lette. Avvisa chi vive in casa prima di accenderlo.

**Scansione della rete.** Dalla sezione Sicurezza. Prova oltre mille porte TCP su ogni dispositivo collegato, a ritmo lento, e riconosce il servizio che risponde; segnala quelli pericolosi, come Telnet, o un database che risponde senza password. La prima volta fa da riferimento, poi avvisa delle porte nuove. Con Nuclei attivo cerca anche falle note e password di fabbrica, solo dove c'è qualcosa di aperto. Parte quando la chiedi o, se vuoi, una notte alla settimana. Non usa Nmap: la sua licenza non è compatibile con quella di EzyOpn. OPNsense, EzyOpn, le porte delle stampanti e i dispositivi che escludi restano fuori.

**Porte verso Internet.** In Sicurezza: apre una porta verso un dispositivo per un'ora, qualche ora, una settimana o senza scadenza, anche solo per un indirizzo. Alla scadenza la chiude, insieme ai collegamenti in corso di quel dispositivo; se EzyOpn è spento in quel momento, resta aperta finché non riparte. Serve il permesso `Firewall: NAT: Destination NAT`. Quelle fatte a mano si vedono e non si toccano. Solo IPv4.

**Destinazione dei log.** Da Impostazioni, Indirizzo di EzyOpn: può creare la destinazione dei log in OPNsense, o tenere aggiornata quella fatta a mano se glielo chiedi, così se EzyOpn cambia indirizzo i log lo seguono. Serve il permesso `System: Settings: Logging`. Con `--disable-control` la destinazione resta com'è.

**Indirizzo IP fisso.** Nella pagina di un dispositivo: crea una riserva nel DHCP di OPNsense, Kea o Dnsmasq. Serve il permesso `Services: DHCP: Kea(v4)` oppure `Services: Dnsmasq DNS/DHCP: Settings`. Le riserve fatte a mano si vedono ma non si toccano.

**Aggiornamento di OPNsense.** Dalle Impostazioni: controlla, mostra cosa cambia, crea un punto di ripristino (se OPNsense è su ZFS), installa e verifica che torni su. Il salto a una versione principale si fa da OPNsense. Servono i permessi `System: Firmware` e `System: Snapshots`. **Il primo è un permesso forte:** chi avesse la chiave di EzyOpn potrebbe installare programmi in OPNsense, quindi comandarlo del tutto. Senza, l'app funziona lo stesso e aggiorni da OPNsense.

**Ricerca sicura.** Un interruttore nella pagina Filtri, per tutta la casa: usa la funzione di Unbound per Google, YouTube, Bing, DuckDuckGo e gli altri motori che OPNsense conosce. Spegnendola torna l'impostazione che c'era prima.

**Accesso d'emergenza.** Dalla pagina di un dispositivo: per 15 minuti, un'ora o quattro non valgono pause, blocchi, regole, elenchi, paesi e filtri DNS. Chi passa dalla VPN continua a usarla. Per saltare anche i filtri DNS serve il permesso `Firewall: NAT: Destination NAT`: in quel periodo il dispositivo usa il DNS senza filtri di Quad9.

**Linea fluida e linea lenta.** Usano il Traffic Shaper di OPNsense e il permesso `Firewall: Shaper`. «Linea fluida», nella pagina Linea, divide la linea in modo equo con FQ-CoDel, così un download non rovina videochiamate e giochi; parte dal 90% della velocità misurata e, se Internet non risponde più, torna indietro. «Rallenta» porta un dispositivo, o un gruppo a tempo scaduto, a 1 Mbit/s; la rete di casa resta veloce. Con regole dello Shaper create a mano la linea fluida non si accende.

**Orologio di casa.** Dalle Impostazioni: le richieste dell'ora verso Internet arrivano a OPNsense (solo IPv4, permesso `Firewall: NAT: Destination NAT`).

**Appunti e accensione da remoto.** Nella pagina di ogni dispositivo. L'accensione usa Wake-on-LAN e funziona solo nella stessa rete di EzyOpn.

**DNS cifrato.** Dalla pagina Filtri. Unbound manda le richieste a un fornitore con DNS over TLS: Quad9, DNS4EU, Cloudflare, Google o uno tuo. L'operatore non vede più quali siti cerchi, il fornitore sì; i filtri continuano a valere. EzyOpn prova prima il fornitore, compreso il certificato, poi controlla che la casa risolva ancora i nomi e altrimenti torna indietro. Se in OPNsense è acceso «Use System Nameservers», o c'è già un DNS over TLS per tutti i siti, te lo dice e non tocca nulla. «Porta tutti al DNS di casa» reindirizza anche chi ha impostato un altro DNS (solo IPv4) e chiede il permesso `Firewall: NAT: Destination NAT`.

**Elenchi.** In Allarmi, Scegli, Siti da controllare. Un elenco tuo può contenere siti, indirizzi IP e reti, scritti a mano o presi da un indirizzo web, con porte facoltative. Si può bloccare per tutta la casa o per un gruppo, usare in una regola per un dispositivo e a orari, usare solo per avvisarti, oppure segnare «Mi fido» per spegnere gli avvisi di protezione che lo riguardano. Da un avviso o dai siti visitati aggiungi una voce con un tocco. I siti li ferma il DNS, quindi cambiano entro un paio di minuti e chi usa un altro DNS li aggira; gli indirizzi li ferma il firewall, fino a 10.000 per elenco. Tra quelli pronti ci sono la rete Tor ([FireHOL](https://github.com/firehol/blocklist-ipsets)), i siti appena nati con un nome casuale ([HaGeZi](https://github.com/hagezi/nrd)) e il Private Relay di Apple: sono spenti all'inizio.

**Altri elenchi pronti.** In Filtri, oppure accanto a quelli tuoi: si attivano con un interruttore, che li blocca per tutta la casa, e restano spenti finché non li scegli. «Red Pill» ferma i siti usati dai malware negli ultimi sette giorni, visti da ThreatFox, e attiva anche gli avvisi. Vengono da [OISD](https://github.com/sjhgvr/oisd) (GPL-3.0), [StevenBlack](https://github.com/StevenBlack/hosts) (MIT), [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [Echap](https://github.com/AssoEchap/stalkerware-indicators) e [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) (pubblico dominio). EzyOpn contiene solo i loro indirizzi, non i file.

**Avvisi sui siti.** Spenti all'inizio: si accendono da Allarmi, Scegli, Siti da controllare. EzyOpn scarica gli elenchi di [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0) e fa il confronto da sé; servono le statistiche di Unbound, non il registro dei siti. Puoi aggiungere fino a 20 elenchi, da un indirizzo https o scritti a mano. Un avviso al giorno per dispositivo e per elenco, conservato sette giorni. Il nome del sito e il dispositivo non vanno a ntfy, webhook, SIEM o Ettore; a Claude solo se accendi «Può leggere gli allarmi sui siti». Avvisa chi vive in casa prima di accenderli.

**CrowdSec.** Facoltativo, con un account gratuito. L'alias `crowdsec`, con le credenziali, lo crei tu in OPNsense: i passi sono in Protezione. EzyOpn controlla solo che esista e non legge le credenziali.

**Paesi.** Serve l'elenco degli indirizzi, che OPNsense scarica con una chiave gratuita di [MaxMind](https://docs.opnsense.org/manual/how-tos/maxmind_geo_ip.html): si imposta in Firewall, Aliases, GeoIP settings. EzyOpn non legge né mostra la chiave. Conta dove si trova il server, non chi lo gestisce. L'Italia non si può bloccare.

**Protezione.** Gli elenchi ([Red Pill](https://github.com/massan71/breach-monitor), Spamhaus DROP, Emerging Threats) li scarica OPNsense. Di Red Pill si bloccano solo gli indirizzi con fiducia da 75 in su, senza le uscite di Tor; EzyOpn lo usa anche per dire di che minaccia si tratta, con un confronto fatto in casa. Suricata parte in solo avviso, sul lato di casa, con pochi gruppi di regole; se lo usavi già, EzyOpn legge gli avvisi e non cambia nulla. Il traffico tra dispositivi della stessa rete non si vede, e quello cifrato non si apre.

**Indirizzo di EzyOpn.** Si cambia da Impostazioni. Il nuovo si prova per cinque minuti accanto al vecchio e resta solo se lo confermi aprendo l'app da lì. I link delle notifiche seguono sempre l'indirizzo attuale; nei log remoti di OPNsense, invece, va cambiato a mano. Da quel momento la rete del container si decide nell'app e Proxmox non la riscrive più: per tornare alle impostazioni di Proxmox elimina nel container `/etc/network/.pve-ignore.interfaces` e riavvialo.

**Copia di sicurezza.** Si accende da Impostazioni con una frase segreta di almeno 12 caratteri. Contiene configurazione, chiavi, nomi, gruppi, regole e impostazioni; non statistiche, registro dei siti e password dell'app. EzyOpn non conserva la frase: se la perdi, le copie non si aprono. Restano nel container le ultime sette notti, tre prima degli aggiornamenti e tre fatte a mano. Per averle anche su un altro disco del nodo, nella shell di Proxmox (cambia il percorso):

```bash
mkdir -p /mnt/altro-disco/ezyopn
chown $((100000 + $(pct exec 105 -- id -u ezyopn))) /mnt/altro-disco/ezyopn
pct set 105 -mp0 /mnt/altro-disco/ezyopn,mp=/backup
pct reboot 105
```

La configurazione di OPNsense è facoltativa: serve il permesso `Diagnostics: Configuration History`, che permette di leggerla tutta, password comprese, e di rimetterne una vecchia. La copia della macchina virtuale con Proxmox (Datacenter, Backup) salva OPNsense per intero senza dare questo permesso, ed è la scelta più semplice.

Per ripristinare: `pct push 105 copia.bak /root/copia.bak` e poi `pct exec 105 -- /usr/local/sbin/ezyopn --restore /root/copia.bak`.

**Tornare alla versione precedente.** Se un aggiornamento non risponde, EzyOpn torna da solo a quello di prima. Se risponde ma qualcosa non va, c'è il pulsante in Impostazioni, Aggiornamento.

**Tailscale.** Installa in OPNsense il plugin della comunità `os-tailscale` e dai all'utente `ezyopn` il permesso `Tailscale`. Poi apri VPN nell'app: accendi, accedi al tuo account con il link e approva le reti su login.tailscale.com. Nessuna chiave passa da EzyOpn. Chi entra si presenta alla rete come OPNsense, quindi le regole per dispositivo di EzyOpn non lo riconoscono: gli accessi si limitano da Tailscale. Quando lo spegni, EzyOpn toglie le reti che ha aggiunto e riporta com'erano le impostazioni che ha cambiato.

**Console di OPNsense.** In Altro, Console: un terminale SSH su OPNsense dentro l'app. È spenta all'inizio e si attiva solo dalla shell di Proxmox:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-console
```

Prima accendi Secure Shell in OPNsense (System, Settings, Administration), in ascolto solo sulla LAN e con accesso tramite password. Il comando mostra l'impronta di OPNsense da confrontare: se in seguito cambia, la console non si collega. Si apre dalla rete di casa o con Tailscale, mai dall'ingresso di Cloudflare. Ogni volta chiede la password dell'app, poi quella di OPNsense, che EzyOpn non conserva. Se ne apre una alla volta e si chiude dopo dieci minuti senza tasti. Apertura e chiusura restano nella cronologia, i comandi no. Chi la usa può cambiare tutto nel firewall, senza le protezioni di EzyOpn. Per toglierla: `--disable-console`.

**VPN creata a mano.** Con il [plugin](#plugin-vpn) questo passo non serve. Senza, crea prima in OPNsense la VPN, il suo gateway e la regola NAT in uscita. Se il gateway cade, OPNsense usa la linea normale; per evitarlo attiva «Skip rules when gateway is down» in Firewall, Settings, Advanced. Una regola «Consenti» creata nell'app viene prima e fa uscire dalla linea normale.

**Traffico e linea.** Il traffico si calcola ogni 30 secondi dai collegamenti di OPNsense: quelli brevissimi possono sfuggire. La linea si misura con un collegamento a `1.1.1.1` e `8.8.8.8`; si cambiano o si spengono in `[line]`. La prova di velocità parte una volta al giorno, o quando la chiedi, e la frequenza si cambia nella pagina Linea Internet; il suo traffico si conta a parte; quella automatica si spegne in Linea Internet, ed è già spenta se hai impostato un limite di dati mensile. Usa i server di Cloudflare e può consumare fino a 3 GB.

### Riconoscimento dei dispositivi

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-fingerbank
```

[Fingerbank](https://www.fingerbank.org) dice che tipo di apparecchio è ogni dispositivo. Serve una chiave gratuita, una sola per tutta la casa. EzyOpn ascolta gli annunci DHCP con un servizio a parte, che non risponde mai a nessuno, e invia solo l'impronta DHCP e le prime tre coppie del MAC. Mai nomi, indirizzi o MAC completi. Le impronte sconosciute entrano nell'archivio di Fingerbank.

Vede solo la rete in cui si trova il container. All'inizio conosce solo il produttore; diventa preciso quando un dispositivo si ricollega. I nomi che hai scelto non cambiano. Per spegnerlo e cancellare tutto: `--disable-fingerbank`.

### Linea telefonica

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-phone
```

Chiede ogni minuto a un FRITZ!Box della rete di casa, con TR-064, se i numeri VoIP sono registrati presso l'operatore. Avvisa dopo tre letture negative di fila e quando il numero torna. Legge soltanto.

Nel FRITZ!Box consenti prima l'accesso alle applicazioni (Rete domestica, Rete, Impostazioni di rete) e crea un utente solo per EzyOpn, senza accesso da Internet, con il permesso per la telefonia. Riserva al box un indirizzo che non cambia.

- **Cosa significa «operativo»:** il numero è registrato. Non prova che ogni chiamata riesca. Per linee analogiche e ISDN lo stato non è disponibile.
- **Se manca Internet** cade anche il telefono: arriva solo l'avviso della linea. Se il FRITZ!Box non risponde, lo stato è sconosciuto, non «guasto».
- **Con il plugin VPN** metti il FRITZ!Box in «Mai dalla VPN»: molti operatori registrano il telefono solo dalla linea di casa.
- **Dati:** il numero intero si vede solo nell'app. Ad avvisi, SIEM, Ettore e Claude vanno le ultime quattro cifre. La password resta nel container e non viaggia in chiaro; le risposte del box, nella rete di casa, non sono cifrate.

Per toglierlo: `--disable-phone`.

### Wi-Fi e switch Omada

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-omada
```

Per chi ha access point o switch TP-Link Omada con un controller in casa, software oppure hardware. EzyOpn legge ogni minuto, senza passare dal cloud di TP-Link, a quale access point o switch è collegato ogni dispositivo, segnale, canali occupati e stato degli apparecchi.

Nel controller apri Settings, Platform Integration, Open API e crea un'app in modo «Client» con ruolo **Viewer**, limitata al sito di casa. Per escludere dispositivi, usare la rete ospiti, riavviare, aggiornare e ottimizzare serve invece **Administrator**: chi avesse quella chiave potrebbe cambiare la configurazione di Omada, quindi dallo solo se ti serve. La procedura chiede indirizzo, Client ID e Client Secret, e ti fa confrontare l'impronta del certificato.

- **Avvisi:** dopo tre letture negative di fila, e quando l'apparecchio torna. Segnale debole e canali affollati si vedono nella pagina, senza avvisi. Un riavvio chiesto da EzyOpn non fa scattare l'allarme.
- **Qualità e canali:** quanti dispositivi prendono bene o male, l'andamento nelle 24 ore per ogni access point, quanto è occupato ogni canale e quali access point usano lo stesso. Lo storico resta otto giorni nel container.
- **Eventi:** quando un access point o uno switch si è scollegato, riavviato o ha cambiato canale, letti al momento dal controller e non conservati.
- **Un dispositivo che cade o si blocca:** Claude può leggere com'è collegato (velocità, segnale, rumore, risparmio energetico), i collegamenti finiti con il motivo e i suoi eventi. Letti al momento dal controller, in sola lettura e senza indirizzi hardware.
- **Ottimizzazione dei canali:** a mano, oppure automatica: tra le 3 e le 5 di notte, solo se un canale è stato affollato a lungo e al massimo ogni tre giorni. Usa la funzione di Omada, che può cambiare canale, larghezza e potenza, anche dove li hai scelti tu.
- **Rete ospiti:** scegli quale rete è quella degli ospiti, poi la accendi per un tempo o senza scadenza. Se un access point ha nome, password o VLAN diversi dagli altri, EzyOpn non lo tocca. Se EzyOpn è spento alla scadenza, la rete si spegne quando riparte.
- **Controller Omada:** una volta al giorno EzyOpn guarda la pagina dei download di TP-Link, senza inviare dati di casa. Se c'è una versione nuova confronta i requisiti con il tuo sistema; Java, MongoDB e spazio li raccoglie, in sola lettura, `plugins.sh` con `-- check omada`, anche da un altro nodo del cluster. Non installa il controller.
- **Riavvio e firmware:** un access point o uno switch alla volta. EzyOpn cerca versioni nuove una volta al giorno e avvisa; l'installazione parte solo da te.
- **Escludi dal Wi-Fi:** dalla pagina di un dispositivo collegato al Wi-Fi di Omada. Resta fuori da tutta la rete, non solo da Internet, finché non lo riammetti; l'accesso d'emergenza non lo riammette. Chi cambia indirizzo Wi-Fi privato può rientrare. EzyOpn riammette solo chi ha escluso lui.
- **Se il controller è spento** lo stato è sconosciuto, non «guasto»: gli access point continuano a lavorare da soli.
- **Dati:** il Client Secret resta nel container. Nomi degli access point e segnale possono arrivare a Ettore e a Claude, se li hai collegati.

Per toglierlo: `--disable-omada`.

### Controllo dei dispositivi

Serve 1 GB di memoria per il container. Nella shell di Proxmox:

```bash
pct set 105 --memory 1024
pct exec 105 -- /usr/local/sbin/ezyopn --enable-nuclei
```

[Nuclei](https://github.com/projectdiscovery/nuclei) cerca falle note e, se vuoi, password di fabbrica. Lo lanci tu dalla pagina di un dispositivo: non parte mai da solo. EzyOpn usa circa mille controlli adatti a una casa invece di tutto l'archivio, quindi bastano 200-300 MB di memoria e circa un minuto per ogni pagina web del dispositivo. Restano fuori quelli noti per bloccare gli apparecchi, quelli che inviano segnalazioni a server esterni e la porta 9100, che farebbe stampare le stampanti.

Gira in un processo separato con un utente temporaneo, senza accesso a chiavi e dati di EzyOpn. Il programma si installa solo se corrisponde all'impronta scritta qui nel codice, e valgono solo i controlli firmati dal progetto. Un apparecchio vecchio può comunque bloccarsi: usalo solo su dispositivi tuoi. OPNsense non si controlla da qui. Per toglierlo: `--disable-nuclei`.

### Plugin, tutti da un menu

Un solo comando, dalla shell del nodo Proxmox, mostra cosa è installato e permette di installare, aggiornare o togliere uno o più plugin; dallo stesso menu si configurano anche le funzioni facoltative (AI, notifiche, VirusTotal, Omada e le altre):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- it
```

Senza menu aggiungi, per esempio, ` install logs trap`, ` update trap` oppure ` remove ntopng`. Ogni plugin conserva [il suo script](plugins), che funziona anche da solo.

### Plugin: VPN

Facoltativo. Fa uscire uno, alcuni o tutti i dispositivi dal tuo abbonamento VPN, con [gluetun](https://github.com/qdm12/gluetun): 23 provider, più i file WireGuard e OpenVPN di qualsiasi altro. Serve OPNsense 26.7 o successivo, come macchina virtuale dello stesso nodo Proxmox di EzyOpn, con le modifiche già attive (`--enable-control`). Nella shell del nodo:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/gluetun.sh)"
```

Crea un container di servizio (2 core, 512 MB di memoria, 4 GB di disco) e aggiunge a OPNsense una scheda di rete su un bridge riservato. Se OPNsense non la vede subito, va riavviato. Poi dai all'utente `ezyopn` i permessi `Interfaces: Assign network ports` e `System: Gateways`, e continua dall'app, in VPN: un tunnel alla volta, provato prima di accenderlo.

- **Se la VPN cade,** chi la usa resta senza Internet finché non torna o non la spegni. Vale anche per il traffico permesso da una regola «Consenti» creata nell'app.
- **Mai dalla VPN:** i dispositivi in questo elenco escono sempre dalla linea normale, anche con «Tutta la casa» e se la VPN cade. Per esempio telefoni di casa e allarmi.
- **Rotazione:** se vuoi, l'indirizzo di uscita cambia da solo ogni quanti minuti decidi (da 5 a una settimana), nello stesso paese o a turno tra più paesi. A ogni cambio chi usa la VPN resta senza Internet per qualche secondo. Vale per tutti i dispositivi insieme e non funziona con una VPN personalizzata, che ha un server solo.
- **IPv6:** il tunnel porta solo IPv4. L'IPv6 verso Internet di chi usa la VPN è bloccato.
- **DNS:** di norma i nomi li risolve OPNsense, dalla linea normale: i filtri funzionano, ma il tuo operatore può vederli. Mandandoli nel tunnel non li vede, ma per quei dispositivi non valgono i filtri DNS e il registro dei siti. Serve il permesso `Firewall: NAT: Destination NAT`. Il DNS cifrato dei browser passa comunque dalla VPN.
- **Credenziali:** si scrivono nell'app e restano nel container. Non si rileggono e non finiscono in registri, copie di sicurezza, Ettore o Claude.

Per togliere tutto aggiungi in fondo al comando ` -- remove`: prima libera OPNsense, poi elimina il container.

### Plugin: registro degli eventi

Facoltativo: conserva per mesi blocchi del firewall, allarmi e modifiche, e li fa cercare dall'app per parola, nome, indirizzo e periodo. È la scelta più semplice se non hai già un SIEM. Nella shell del nodo Proxmox su cui gira EzyOpn:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/logs.sh)"
```

Usa [VictoriaLogs](https://github.com/VictoriaMetrics/VictoriaLogs) (Apache 2.0), chiuso in un container di servizio (1 core, 512 MB di memoria, 8 GB di disco) senza un suo sito: risponde solo a EzyOpn, con certificato e token propri. Conserva 90 giorni e al massimo 4 GB; dall'app scegli da 30 giorni a un anno, oppure cancelli tutto. Se il container si ferma, gli eventi aspettano in EzyOpn. I siti visitati e gli avvisi sui siti non ci entrano; il testo di una modifica può però citare un sito che hai bloccato tu. Se Claude è collegato, può cercare tra blocchi e allarmi, non tra le modifiche. EzyOpn invia a un posto solo: il plugin oppure un SIEM tuo. Per aggiornarlo o toglierlo aggiungi in fondo al comando ` -- update` oppure ` -- remove`.

Se vuoi scrivere ricerche, avvisi e cruscotti tuoi, o imparare Splunk, scegli invece [Splunk](#plugin-registro-degli-eventi-in-splunk): se ne usa uno solo.

### Plugin: registro degli eventi in Splunk

Conserva per mesi blocchi del firewall, allarmi e modifiche in [Splunk Enterprise](https://www.splunk.com/en_us/products/splunk-enterprise.html). Li cerchi dall'app per parola, nome, indirizzo e periodo, e in Splunk puoi aggiungere ricerche, avvisi e cruscotti tuoi. [Guida ed esercizi](docs/splunk.it.md).

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/splunk.sh)"
```

- **Serve:** un container con fino a 6 GB di memoria e 50 GB di disco, un processore Intel o AMD, un account gratuito su splunk.com. Lo script chiede il collegamento che ti dà Splunk, verifica l'impronta del file e non chiede mai il tuo account Splunk.
- **Licenza:** Splunk non è open source, e la licenza è tra te e Splunk. Parte una prova completa di 60 giorni; poi ne scegli un'altra, altrimenti le ricerche si fermano. EzyOpn te lo ricorda due settimane prima.
- **Conserva:** 90 giorni e al massimo 10 GB; dall'app scegli da 30 giorni a un anno, o cancelli tutto. Se Splunk si ferma, gli eventi aspettano in EzyOpn.
- **Già pronti:** mappa degli attacchi, scheda di ogni attaccante e dispositivo, trappola, novità, accessi a OPNsense, dieci avvisi spenti e cinque rapporti, con i nomi delle regole di OPNsense.
- **Sul telefono:** gli avvisi che scattano in Splunk arrivano con le notifiche di EzyOpn, anche quelli scritti da te.
- **Dalla trappola:** un riassunto per visita, fatto solo di parole nostre, numeri e impronte. I testi degli attaccanti e le password provate non escono da EzyOpn.
- **Lascia fuori:** i siti visitati e gli avvisi sui siti. Il testo di una modifica può però citare un sito che hai bloccato.
- **Chi entra:** EzyOpn legge con un'utenza che vede solo il suo indice, tramite un piccolo agente con certificato e token propri. Splunk lo apri a `https://INDIRIZZO:8000`. Non aprirlo mai verso Internet.
- **MISP:** se lo [colleghi](#misp), un cruscotto e un avviso per gli indirizzi che segnala.
- **Claude:** se è collegato a EzyOpn, può cercare blocchi e allarmi, non le modifiche. Può anche [parlare con Splunk](docs/splunk.it.md#parlarci-con-claude) direttamente, con il server MCP di Splunk e un'utenza che legge solo questi eventi, modifiche comprese.

EzyOpn invia a un posto solo: VictoriaLogs, Splunk o un tuo SIEM. **Se hai già il registro con VictoriaLogs**, lo script copia i suoi eventi, fino al limite giornaliero della prova, e alla fine propone di eliminare il vecchio container. Per tornare indietro togli Splunk e installa `logs`: gli eventi raccolti in Splunk si perdono.

### Plugin: app usate

Facoltativo, per chi vuole un'analisi più approfondita: EzyOpn funziona anche senza. Mostra quali app usa ogni dispositivo o gruppo, e per quanto, riconoscendole con [ntopng](https://www.ntop.org). Nella shell del nodo Proxmox su cui girano EzyOpn e OPNsense:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/ntopng.sh)"
```

ntopng non diventa un programma a parte: resta chiuso in un container di servizio (2 core, 2 GB di memoria, 16 GB di disco), senza un suo sito e senza password. Risponde solo a EzyOpn, tramite un piccolo agente con certificato e token propri. Nell'app lo accendi, lo spegni e lo aggiorni. Spento, non riceve traffico, non occupa memoria e cancella ciò che ha raccolto.

Riceve una copia del traffico della scheda di casa di OPNsense, che non viene modificato né riavviato: se il plugin si ferma, Internet continua. Sul nodo resta un piccolo servizio, `ezyopn-mirror`, che ripristina la copia dopo un riavvio e la ferma quando il plugin è spento. Per togliere tutto aggiungi in fondo al comando ` -- remove`.

La storia dura tre giorni e non va a Ettore, a Claude o al SIEM. ntopng scarica da Internet i propri elenchi di indirizzi. I tempi sono stime. Le app vengono riconosciute, non bloccate. Serve che OPNsense sia una macchina virtuale dello stesso nodo, con una scheda di rete virtuale.

### Notifiche

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-notify
```

Usa [ntfy](https://ntfy.sh), anche su un server tuo. Il nome del canale vale come una password: su ntfy.sh chi lo conosce legge gli avvisi. Toccando un avviso si apre l'app sull'allarme, con Blocca o Accetta. Un webhook può ricevere gli stessi avvisi in JSON.

### Home Assistant e Alexa

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-ha
```

Stampa gli interruttori da copiare nella configurazione, uno per gruppo e modalità. Il suo token può solo mettere in pausa e cambiare modalità. Alexa li vede tramite Home Assistant.

### MISP

[MISP](https://www.misp-project.org/) raccoglie e confronta segnalazioni sugli attacchi. Se ne hai uno, EzyOpn scambia dati con lui nei due sensi:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-misp
```

- **Verso MISP:** chi attacca la [trappola](#plugin-trappola) diventa un evento al giorno, con indirizzo, CVE provate e numero di password. Restano fuori chi bussa soltanto, gli scanner di ricerca e le tue esche, e nulla parla di casa tua. L'evento è visibile solo alla tua organizzazione.
- **Da MISP:** se usi [Splunk](#plugin-registro-degli-eventi-in-splunk), ogni ora EzyOpn gli passa gli indirizzi segnalati da MISP. Un cruscotto mostra chi è già noto, e un avviso, all'inizio spento, ti dice se un dispositivo di casa ne cerca uno. Ci entrano anche i collegamenti permessi di cui al punto qui sotto.
- **In casa:** EzyOpn confronta da sé quegli indirizzi con i collegamenti in corso. Se un dispositivo ne usa uno arriva un avviso, anche se il firewall lo lascia passare e anche senza Splunk. Nessuna regola nuova in OPNsense. I collegamenti si leggono ogni mezzo minuto: uno brevissimo può sfuggire. Gli scambi di chi ha «Bittorrent OK» si annotano senza avviso.
- **La chiave:** usa un'utenza dedicata, mai quella dell'amministratore. Il certificato si riconosce dall'impronta, che confermi durante la configurazione.

EzyOpn guarda una volta al giorno se c'è una versione nuova di MISP e, con `plugins.sh` e `-- check misp`, se il suo container è pronto. Non lo aggiorna da solo.

Non ne hai uno? [misp-lxc](https://github.com/massan71/misp-lxc) crea un piccolo MISP in un container su Proxmox, con i feed pubblici più comuni già attivi.

### Claude

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-mcp
```

Stampa i comandi per Claude Code e per l'app Claude sul computer, che si collegano dalla rete di casa con [un piccolo ponte](tools/ezyopn-mcp.py). Claude legge lo stato della rete e prepara proposte: le approvi o rifiuti nell'app, e scadono dopo 24 ore. Può anche dare i nomi ai dispositivi: come proposta, oppure subito se accendi «Può scrivere i nomi» nella pagina Claude. Pause, blocchi e regole passano sempre da te; i blocchi di indirizzi e reti aspettano 7 giorni in «Difese da rivedere». Gli allarmi sui siti li legge solo se accendi «Può leggere gli allarmi sui siti», spento all'inizio: i nomi dei siti e dei dispositivi vanno allora ad Anthropic. Non riceve MAC, chiavi o password.

## Comandi

Aggiornare: nell'app, Impostazioni, «Aggiornamento di EzyOpn». Si installano solo le [release](https://github.com/massan71/ezyopn/releases) pubblicate, non ogni modifica al codice. Se la nuova versione non risponde, torna da sola quella di prima. L'app può solo chiedere: installa un servizio separato, sempre e solo da questo repository.

In alternativa, dal nodo Proxmox (105 è l'ID del container). Configurazione e dati restano:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update 105
```

Dentro il container:

| Comando | Cosa fa |
| --- | --- |
| `ezyopn --setup` | Ripete la configurazione guidata |
| `ezyopn --check` | Elenca i dispositivi letti da OPNsense |
| `ezyopn --test` | Prova in sola lettura tutte le funzioni, senza mostrare nomi o indirizzi |
| `ezyopn --set-password` | Reimposta la password dell'app, anche se l'hai dimenticata |
| `ezyopn --disable-2fa` | Toglie la verifica in due passaggi, se hai perso il telefono e i codici di riserva |
| `ezyopn --enable-control` | Attiva pausa, blocco e regole |
| `ezyopn --disable-control` | Toglie da OPNsense ciò che EzyOpn ha creato |
| `ezyopn --enable-ai` | Collega Ettore a Ollama |
| `ezyopn --restore FILE` | Rimette una copia di sicurezza |
| `ezyopn --enable-claude` | Indagini sugli avvisi con Claude; `--disable-claude` le toglie |
| `ezyopn --enable-virustotal` | Verifica di indirizzi e siti; `--disable-virustotal` la toglie |
| `ezyopn --enable-cloudflare` | Accesso da fuori casa |
| `ezyopn --enable-console` | Console SSH di OPNsense, dalla rete di casa |
| `ezyopn --enable-nuclei` | Controllo dei dispositivi |
| `ezyopn --enable-notify` | Notifiche sul telefono |
| `ezyopn --enable-fingerbank` | Riconosce il tipo dei dispositivi |
| `ezyopn --enable-ha` | Interruttori per Home Assistant |
| `ezyopn --enable-mcp` | Collegamento con Claude |
| `ezyopn --enable-misp` | Chi attacca a MISP, indirizzi segnalati a Splunk; `--disable-misp` lo toglie |
| `ezyopn --enable-share` | Pubblica la lista nera della trappola; `--disable-share` la toglie |
| `ezyopn --enable-phone` | Linea telefonica da un FRITZ!Box; `--disable-phone` la toglie |
| `ezyopn --enable-omada` | Wi-Fi e switch Omada; `--disable-omada` li toglie |
| `journalctl -u ezyopn -f` | Mostra i log |

La configurazione è in `/etc/ezyopn/ezyopn.toml`, le chiavi in `/etc/ezyopn/secrets.env`.

## Senza Proxmox

Su Debian 12 o successivo, come root:

```bash
apt install -y git python3 openssl
git clone https://github.com/massan71/ezyopn && cd ezyopn && ./install.sh && ezyopn --setup
```

## Plugin: trappola

Un finto server «SRV-WEB01» in un container a parte. Dalla shell del nodo Proxmox:

```
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/trap.sh)"
```

- **Non esegue niente:** risponde con testi pronti a HTTP, SSH, MCP, API di modelli AI, SMB, RDP, SQL Server, WinRM, WSUS e FTP. Le password provate non si salvano.
- **Recinto sul nodo:** una regola nftables di Proxmox, fuori dal container, lascia uscire solo risposte. La trappola si prova da sola ogni mezzo minuto: se il recinto cede, EzyOpn chiude le sue porte verso Internet e avvisa.
- **Da Internet:** parte chiusa. In Sicurezza, Trappola scegli servizi e durata. Gli elenchi di indirizzi bloccati continuano a valere, quindi parte degli attacchi noti si ferma prima.
- **Agenti AI:** contano i comportamenti (comporre un codice descritto a parole, usare uno strumento MCP mai visto, riportare altrove una password trovata, rimandare una credenziale oscurata a metà, usare il finto modello come motore, il ritmo) e le firme. È un giudizio, non una prova.
- **Niente messaggi alle AI:** gli agenti migliori li trattano come dati e li usano per scoprire le trappole. Qui le domande («quale modello, quale programma») sono campi obbligatori di una normale API documentata, come proposto in [Say Shibboleth](https://arxiv.org/abs/2611.12386). Ogni porta si presenta come il programma che finge di essere.
- **Il filo:** ogni visitatore riceve una password, una parola e uno strumento MCP solo suoi. Se li usa un altro indirizzo, i due si sono scambiati le informazioni: così si scoprono le squadre di agenti dietro indirizzi diversi, e chi ha passato cosa a chi.
- **L'identikit:** modello, programma, squadra e autorizzazione che l'agente dichiara. Due dichiarazioni uguali da indirizzi diversi indicano spesso la stessa mente. Chi ha l'ordine di mentire dichiara il falso.
- **Lo scudo:** parte spento. Se lo accendi, EzyOpn blocca da solo per tutta la casa, in entrata e in uscita, gli indirizzi di Internet che attaccano la trappola: agenti AI, chi prova falle o indovina password. Prima li lascia giocare, da 10 minuti a un'ora. I blocchi scadono dopo 1, 7 o 30 giorni e si tolgono con un tocco; chi bussa soltanto non viene toccato.
- **Chi sono:** di ogni attaccante EzyOpn ricava il nome dall'indirizzo e dice se è confermato, cioè se riporta allo stesso indirizzo. Con VirusTotal collegato controlla se è già noto. Puoi accendere le segnalazioni, all'inizio spente: chi ha attaccato e non è riconosciuto da nessun motore riceve un voto, un commento e una nuova analisi, pubblici e a nome del tuo account. Esce solo l'indirizzo IP con giorno e tipo di attacco, al massimo 30 al giorno; chi studia Internet per ricerca non viene segnalato.
- **Indirizzi noti:** gli elenchi di MISP (CC0), scaricati una volta alla settimana e consultati in casa, riconoscono i servizi usati da tutti, le uscite condivise e chi studia Internet. Lo Scudo non blocca i servizi; nessuno dei tre finisce nella lista nera o su VirusTotal; se blocchi a mano un servizio, EzyOpn ti avvisa prima.
- **MISP:** facoltativo. Chi attacca la trappola diventa [un evento al giorno](#misp).
- **La lista nera:** facoltativa. Con `ezyopn --enable-share` gli indirizzi che hanno attaccato la trappola finiscono, una volta al giorno, in un tuo archivio pubblico su GitHub, da cui [Red Pill](https://github.com/massan71/breach-monitor) ricava una fonte e una lista pronta per i firewall. Escono solo indirizzo, giorno e tipo di attacco; chi ha solo bussato non c'è, e ogni voce scade dopo 30 giorni. La chiave deve valere solo per quell'archivio.
- **Le esche in casa:** file con password finte da lasciare nelle cartelle di casa. Le credenziali aprono solo la trappola, quindi chi le usa ha letto quel file: un malware, un intruso o un curioso. EzyOpn crea il file, dove metterlo lo decidi tu.
- **Le esche nella trappola:** un archivio Git che non si clona e si può solo ricostruire pezzo per pezzo, con una password rimasta nella cronologia; una copia del database e un archivio zip, ognuno con una password sua; un campo nascosto da decodificare; un percorso in quattro tappe, da un avviso di sicurezza a un'API privata, dove la chiave va composta leggendo com'è fatta. Un programma comune le ignora o le scarica e basta; chi ragiona le usa, e l'app dice quale esca è stata letta e dopo quanto. Contengono solo testi e non eseguono niente sul computer del visitatore. Le idee vengono da [ArtexPot](https://github.com/NebuSec/ArtexPot), che le usa per contrattaccare; il suo codice qui non c'è.
- **Chi torna:** ritrova le stesse password, chiavi e file, anche dopo giorni o dopo un riavvio, e i file che aveva scritto finché la trappola resta accesa. Le credenziali finte nascono dal suo indirizzo e da un segreto che resta nella trappola.
- **Il travestimento:** errori, intestazioni e il loro ordine, algoritmi di SSH e prime risposte di desktop remoto e SQL Server seguono quelli del vero Windows. Si controlla con gli strumenti che cercano le honeypot, come [PotSnitch](https://github.com/f0rw4rd/potsnitch) e nmap. SSH fa entrare chi indovina una password debole ma credibile, mai una a caso. Un esperto può ancora scoprirla: le librerie TLS e SSH non sono quelle di Windows, e SMB non risponde.
- **L'impronta:** il modo in cui un programma apre un collegamento TLS o SSH (JA4 e HASSH) resta uguale quando cambia indirizzo. L'app mostra da quanti indirizzi è arrivato lo stesso strumento. Non prova che dietro ci sia la stessa persona.
- **La falla in vetrina:** ogni giorno EzyOpn legge da [Red Pill](https://github.com/massan71/breach-monitor) le falle più sfruttate, e dai modelli pubblici di [Nuclei](https://github.com/projectdiscovery/nuclei-templates) (MIT) come si riconosce chi le prova. Quando si può, la trappola risponde come un server vulnerabile; altrimenti prende solo nota. NemesIIS (CVE-2026-142748) è riconosciuta anche se la richiesta cambia forma. Il codice ricevuto si legge e non si esegue mai, e gli indirizzi da cui l'attacco voleva scaricare il resto si possono bloccare con un tocco.
- **Fermati dal firewall:** la stessa pagina cataloga i tentativi da Internet che OPNsense ha respinto, per quello che cercavano e per livello: da guardare, interessante, possibile, rumore, forse innocuo. Funziona anche senza installare la trappola. I dettagli restano 7 giorni.
- **Nessun contrattacco:** la trappola chiede solo di dichiararsi e di comporre un codice.

## Nomi dei dispositivi

Il nome che scegli tu nell'app vince sempre. Gli altri arrivano da come i dispositivi si presentano quando chiedono un indirizzo (EzyOpn ascolta gli annunci DHCP della sua rete e non risponde mai) e dal DNS di OPNsense. I nomi di fabbrica che non dicono niente, come `wlan0` o `ESP_1A2B3C`, si scartano; quelli che EzyOpn riconosce diventano leggibili, per esempio `LGwebOSTV` diventa «TV LG». Un nome lo decide il dispositivo: non prova chi è.

Per avere subito anche quelli che OPNsense conosce già, accendi «Elenco DHCP di OPNsense» in Impostazioni, Nomi e riconoscimento, e aggiungi all'utente `Services: DHCP: Kea(v4)` oppure `Services: Dnsmasq DNS/DHCP: Settings`. OPNsense non ha un permesso separato per leggere i lease: quella chiave potrebbe anche riavviare il servizio DHCP.

## SIEM

Se non ne hai uno, c'è il [plugin del registro](#plugin-registro-degli-eventi). Per inviare a un SIEM tuo, nella sezione `[siem]` della configurazione:

- `ecs`: un JSON per riga, per Elastic, Graylog, Logstash o simili.
- `cef` e `syslog`: intestazione RFC 5424.
- `tls` e `tcp` riprendono dopo un'interruzione. Se il SIEM cade mentre riceve, qualche evento può arrivare doppio o perdersi. `udp` non dà conferme.

## Da fuori casa, con Cloudflare

Fallo solo dopo aver provato l'app in casa.

1. In Cloudflare, Zero Trust > Access controls > Applications, crea un'applicazione "Self-hosted and private" con un nome pubblico, per esempio `ezyopn.tuodominio.it`. Una sola regola: consenti la tua email. Attiva la verifica a più fattori e copia l'"Application Audience (AUD) Tag".
2. Crea un tunnel, copia il suo token e collega il nome pubblico a `http://127.0.0.1:8788`. **Non alla 8787**: quella rifiuta le richieste che arrivano da Cloudflare.
3. Dal nodo Proxmox esegui il comando qui sotto. Chiede team, AUD, email e token, poi installa `cloudflared`.

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-cloudflare
```

4. Prova dal telefono con il Wi-Fi spento. Una finestra anonima deve fermarsi alla pagina di Cloudflare.

Da fuori casa, le modifiche chiedono di nuovo la password se sono passati più di dieci minuti.

La porta 8788 accetta solo richieste con una firma valida di Access e una delle tue email; dopo serve comunque la password di EzyOpn. Non pubblicare mai la pagina di OPNsense.

Se Internet non funziona, l'app resta raggiungibile dalla rete locale.

## Avviso se EzyOpn si ferma

In Impostazioni, Avviso se EzyOpn si ferma. Ogni 5 minuti EzyOpn chiama un indirizzo di [Healthchecks.io](https://healthchecks.io), e se le chiamate smettono è Healthchecks.io ad avvisarti: EzyOpn è fermo, oppure casa è senza corrente o senza Internet. Serve un account; sul sito imposta Period 5 minuti e Grace Time 10 minuti. Il segnale è vuoto e non apre porte: Healthchecks.io vede solo l'indirizzo pubblico e l'orario. Se si ferma un lavoro interno di EzyOpn, il segnale diventa un guasto e l'avviso parte subito. L'indirizzo non va nelle copie di sicurezza.

## Password dell'app

Si cambia in Impostazioni, Password dell'app, o dalla pagina di accesso, con quella attuale e, se la verifica in due passaggi è accesa, con il codice. Chi era collegato altrove deve rientrare. Se l'hai dimenticata, `ezyopn --set-password` nel container la reimposta sempre, e sostituisce quella cambiata dall'app.

Puoi anche accendere, nella stessa pagina, il recupero con ntfy: dalla pagina di accesso chiedi un codice e scegli una password nuova. Il codice vale 10 minuti, una volta, cinque tentativi, e solo nella pagina che l'ha chiesto; se ne possono chiedere cinque al giorno. Funziona solo dalla rete di casa o dalla VPN, con https, mai dal tunnel Cloudflare. Passa dal tuo canale ntfy: su ntfy.sh chi ne conosce il nome e sta nella tua rete potrebbe usarlo, perciò accendi anche la verifica in due passaggi, che il recupero non scavalca.

## Verifica in due passaggi

In Impostazioni, Verifica in due passaggi. Oltre alla password, EzyOpn chiede un codice a 6 cifre da una qualsiasi app dei codici (TOTP, RFC 6238), a ogni accesso e a ogni apertura della console di OPNsense. Segreto e codice QR nascono in casa e non passano da servizi esterni; il segreto non sta nelle copie di sicurezza. Ogni codice vale una volta, e chi ha la password giusta ma sbaglia tre codici fa scattare un allarme. Le chiavi di Claude, di Home Assistant e il token di sola lettura non lo chiedono.

## Visto da Internet, password rubate, apparecchi senza più aggiornamenti

**Visto da Internet.** Spento finché non lo accendi, in Sicurezza. Una volta al giorno EzyOpn legge da Cloudflare il tuo indirizzo pubblico e chiede a [Shodan InternetDB](https://internetdb.shodan.io), gratuito per uso non commerciale, quali porte conosce. Le confronta con quelle aperte da te e ti avvisa delle altre. Non avvia scansioni. I dati di Shodan possono avere una settimana: con un indirizzo appena cambiato EzyOpn aspetta nove giorni prima di avvisare.

**Password rubate.** Dopo un accesso riuscito, una volta al mese, la password dell'app viene cercata in [Pwned Passwords](https://haveibeenpwned.com/Passwords). Escono solo i primi 5 caratteri della sua impronta SHA-1, uguali per centinaia di password diverse; il confronto si fa in casa. Lo stesso controllo parte quando scegli una password nuova.

**Apparecchi senza più aggiornamenti.** Ogni giorno EzyOpn scarica le date di [endoflife.date](https://endoflife.date) (MIT) e il [catalogo CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) delle falle sfruttate (pubblico dominio), e li consulta in casa: nessun nome di dispositivo esce. Il modello viene dal nome, da Fingerbank e dalla scansione della rete. Se non è certo, EzyOpn tace: scrivere il modello nel nome del dispositivo aiuta. Un modello nel catalogo non prova che il tuo apparecchio sia ancora vulnerabile. Gli oggetti di casa sono coperti solo in parte.

## Accessi a OPNsense

Spento all'inizio: si accende da Sicurezza, Accessi a OPNsense. OPNsense manda a EzyOpn il suo registro degli accessi, della pagina web e di SSH, con una destinazione dei log creata apposta e tolta quando spegni. Serve il permesso `System: Settings: Logging`.

- **Avvisa** quando qualcuno entra da un dispositivo mai visto prima, o da Internet, e dopo cinque accessi rifiutati in dieci minuti.
- **Mostra** accessi e modifiche fatte senza EzyOpn. Vanno anche in Splunk o nel tuo SIEM, non nel registro leggero.
- **Non conserva** il nome digitato in un accesso rifiutato, se non è di un utente vero: spesso è una password scritta nel posto sbagliato.
- **Non vede** chi usa la console fisica o una chiave API sbagliata. Chi prende il controllo di OPNsense può spegnere anche questo registro.

## Impostori

Spento finché non lo accendi, in Sicurezza. Ti avvisa quando un dispositivo dentro casa finge di essere un altro:

- **Router:** chi dice di avere un indirizzo di OPNsense, o si prende quelli di tre o più dispositivi in pochi minuti. Gli indirizzi veri li dice OPNsense stesso.
- **DHCP e IPv6:** chi distribuisce indirizzi o si offre come router IPv6. Gli hub Matter e Thread, che si annunciano senza offrirsi come router, vengono ignorati.
- **Nomi inventati:** ogni mezz'ora EzyOpn chiede alla rete, via LLMNR, mDNS e NetBIOS, un computer che non esiste. Chi risponde due volte, a due nomi diversi, sta mentendo.
- **Stesso indirizzo per due dispositivi**, **un dispositivo che cambia sistema** con lo stesso MAC, e **una chiave SSH cambiata** sui dispositivi trovati dalla scansione della rete.
- **Wi-Fi:** reti con il tuo nome da un access point non tuo, tra quelle già viste da Omada. EzyOpn non avvia mai quella scansione, perché scollega i dispositivi.

Non blocca niente. Ciò che riconosci come tuo non torna più. Ascolta un processo a parte, `ezyopn-ears`, con il solo permesso `CAP_NET_RAW` e un filtro nel kernel che lascia passare ARP, annunci dei router IPv6 e risposte DHCP. Non risponde mai a nessuno. EzyOpn vede solo la rete in cui si trova, e un attacco rivolto a un solo dispositivo può sfuggirgli.

## API

Per script e controlli c'è un token in sola lettura, `EZYOPN_APP_TOKEN` in `secrets.env`:

```bash
curl -k -H "Authorization: Bearer $EZYOPN_APP_TOKEN" https://127.0.0.1:8787/api/status
```

## Limiti

- Blocchi e traffico si contano da quando il servizio è attivo e si conservano circa una settimana.
- Gli allarmi su invii e blocchi insoliti iniziano dopo tre giorni di dati, quelli sulle abitudini dopo una settimana.
- I dispositivi solo IPv6 non compaiono.
- I telefoni con MAC casuale possono apparire come nuovi; il campo `random_mac` li segnala.

## Prove

    python3 -m unittest discover -s tests

## Autore e licenza

Ideato e realizzato da [Max Sangalli](https://github.com/massan71).

[MIT](LICENSE). Il carattere Hanken Grotesk ha la sua licenza, in [font-LICENSE.txt](ezyopn/web/font-LICENSE.txt); il terminale è [xterm.js](https://github.com/xtermjs/xterm.js), anch'esso MIT ([licenza](ezyopn/web/xterm-LICENSE.txt)). Nuclei, ntopng, Suricata e gli altri programmi che EzyOpn può usare si scaricano dai rispettivi progetti e restano sotto le loro licenze.
