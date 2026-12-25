# EzyOpn

Un'app semplice per tenere d'occhio la tua rete con [OPNsense](https://opnsense.org), dal telefono o dal PC.

![Home, dispositivi e allarmi di EzyOpn, con dati di prova](docs/anteprima.png)

- **Home:** collegamenti bloccati ora per ora, stato del firewall e del SIEM.
- **Dispositivi:** chi è in rete, con nomi scelti da te e ciò che gli è stato bloccato.
- **Allarmi:** avviso quando compare un dispositivo mai visto.
- **SIEM (facoltativo):** inoltra blocchi e allarmi in ECS, CEF o syslog, con una coda su disco se il SIEM è spento.

Legge soltanto: non può modificare OPNsense. Usa l'API ufficiale e la libreria standard di Python, senza altre dipendenze.

> Versione iniziale, provata con un firewall simulato. Le segnalazioni sono benvenute.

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

1. In Cloudflare Zero Trust crea prima l'applicazione in Access, di tipo self-hosted, per esempio `ezyopn.tuodominio.it`. Una sola regola: consenti la tua email. Attiva la verifica a più fattori. Copia l'"Application Audience (AUD) Tag".
2. In `/etc/ezyopn/ezyopn.toml`, sezione `[access]`, imposta `enabled = true`, `team`, `aud` ed `emails`, poi `systemctl restart ezyopn`.
3. Crea il tunnel e installa `cloudflared` nell'LXC con il comando che ti mostra Cloudflare. Il token del tunnel è un segreto.
4. Collega il nome pubblico a `http://127.0.0.1:8788`. **Non alla 8787**: quella rifiuta le richieste che arrivano da Cloudflare.
5. Prova dal telefono con il Wi-Fi spento. Una finestra anonima deve fermarsi alla pagina di Cloudflare.

La porta 8788 accetta solo richieste con una firma valida di Access e una delle tue email; dopo serve comunque la password di EzyOpn. Non pubblicare mai la pagina di OPNsense.

Se Internet non funziona, l'app resta raggiungibile dalla rete locale.

## API

Per script e controlli c'è un token in sola lettura, `EZYOPN_APP_TOKEN` in `secrets.env`:

```bash
curl -k -H "Authorization: Bearer $EZYOPN_APP_TOKEN" https://127.0.0.1:8787/api/status
```

## Limiti

- Niente traffico per dispositivo, blocchi DNS, regole, Ettore e server MCP: non compaiono ancora nell'app.
- I blocchi per ora e per dispositivo si contano da quando il servizio è attivo e si conservano 7 giorni.
- I dispositivi solo IPv6 non compaiono.
- I telefoni con MAC casuale possono apparire come nuovi; il campo `random_mac` li segnala.

## Prove

    python3 -m unittest discover -s tests
