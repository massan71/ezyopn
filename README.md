# EzyOpn

Un'app semplice per vedere e governare la tua rete con [OPNsense](https://opnsense.org), dal telefono o dal PC.

<table>
<tr>
<td align="center" valign="top"><img src="docs/home.png" width="220" alt="Home con i collegamenti bloccati ora per ora"><br><b>Home</b></td>
<td align="center" valign="top"><img src="docs/dispositivi.png" width="220" alt="Elenco dei dispositivi con rete, indirizzo e stato"><br><b>Dispositivi</b></td>
<td align="center" valign="top"><img src="docs/pausa.png" width="220" alt="Scheda di un dispositivo con Internet in pausa"><br><b>Pausa Internet</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/ettore.png" width="220" alt="Ettore propone una regola a partire da una frase"><br><b>Ettore</b></td>
<td align="center" valign="top"><img src="docs/regola-nuova.png" width="220" alt="Riepilogo di una regola prima di applicarla"><br><b>Procedura guidata</b></td>
<td align="center" valign="top"><img src="docs/regole.png" width="220" alt="Una regola in prova che attende la conferma"><br><b>Regola in prova</b></td>
</tr>
</table>

<sub>Schermate con dati inventati.</sub>

- **Home:** collegamenti bloccati ora per ora, stato del firewall e del SIEM.
- **Dispositivi:** chi è in rete, con nomi scelti da te e ciò che gli è stato bloccato.
- **Pausa e blocco:** togli Internet a un dispositivo per un'ora, o bloccalo del tutto.
- **Regole:** una procedura guidata in cinque passi. Ogni regola parte in prova e si spegne da sola se non la confermi.
- **Ettore:** il copilota, con l'API di Ollama. Risponde sulla rete e prepara le regole; le applichi tu.
- **Allarmi:** avviso quando compare un dispositivo mai visto ([schermata](docs/allarmi.png)).
- **SIEM (facoltativo):** inoltra blocchi e allarmi in ECS, CEF o syslog, con una coda su disco se il SIEM è spento.

Appena installato legge soltanto. Pausa, regole ed Ettore si attivano a parte. Usa l'API ufficiale e la libreria standard di Python, senza altre dipendenze.

> Versione iniziale. Installazione, app e modifiche a OPNsense sono in uso su un sistema vero; Ettore e tunnel Cloudflare sono stati provati con sistemi simulati. Le segnalazioni sono benvenute.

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

Se OPNsense non è ancora pronto, rispondi `dopo`: il container resta installato e completi la configurazione più tardi.

Il container deve avere un indirizzo che non cambia: scegli un IP fisso, oppure riserva quello assegnato dal DHCP.

## 3. Attiva i log

In OPNsense, System > Settings > Logging > Remote, aggiungi una destinazione: trasporto UDP(4), applicazione `filterlog`, IP del container, porta 5514. I blocchi compaiono solo per le regole che hanno il log attivo.

## 4. Apri l'app

Vai su `https://IP-DEL-CONTAINER:8787`. Il browser avvisa perché il certificato è autofirmato: puoi usarne uno tuo cambiando `cert_file` e `key_file`. Non aprire questa porta verso Internet.

Se il container sta in una rete raggiungibile solo da Proxmox, apri un tunnel dal PC e usa `https://localhost:8787`:

```bash
ssh -L 8787:IP-DEL-CONTAINER:8787 root@IP-DI-PROXMOX
```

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

## Comandi

Aggiornare, dal nodo Proxmox (105 è l'ID del container). Configurazione e dati restano:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update 105
```

Dentro il container:

| Comando | Cosa fa |
| --- | --- |
| `ezyopn --setup` | Ripete la configurazione guidata |
| `ezyopn --check` | Prova la lettura da OPNsense |
| `ezyopn --set-password` | Cambia la password dell'app |
| `ezyopn --enable-control` | Attiva pausa, blocco e regole |
| `ezyopn --disable-control` | Toglie da OPNsense ciò che EzyOpn ha creato |
| `ezyopn --enable-ai` | Collega Ettore a Ollama |
| `ezyopn --enable-cloudflare` | Accesso da fuori casa |
| `journalctl -u ezyopn -f` | Mostra i log |

La configurazione è in `/etc/ezyopn/ezyopn.toml`, le chiavi in `/etc/ezyopn/secrets.env`.

## Senza Proxmox

Su Debian 12 o successivo, come root:

```bash
apt install -y git python3 openssl
git clone https://github.com/massan71/ezyopn && cd ezyopn && ./install.sh && ezyopn --setup
```

## Nomi dei dispositivi

I nomi arrivano dal DNS di OPNsense, oppure li scegli tu nell'app. Se ne mancano molti, imposta `dhcp` a `kea` o `dnsmasq` e aggiungi all'utente `Services: DHCP: Kea(v4)` oppure `Services: Dnsmasq DNS/DHCP: Settings`. OPNsense non ha un permesso separato per leggere i lease: quella chiave potrebbe anche riavviare il servizio DHCP.

## SIEM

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

## API

Per script e controlli c'è un token in sola lettura, `EZYOPN_APP_TOKEN` in `secrets.env`:

```bash
curl -k -H "Authorization: Bearer $EZYOPN_APP_TOKEN" https://127.0.0.1:8787/api/status
```

## Limiti

- Niente traffico per dispositivo, blocchi DNS e server MCP, per ora.
- I blocchi per ora e per dispositivo si contano da quando il servizio è attivo e si conservano 7 giorni.
- I dispositivi solo IPv6 non compaiono.
- I telefoni con MAC casuale possono apparire come nuovi; il campo `random_mac` li segnala.

## Prove

    python3 -m unittest discover -s tests
