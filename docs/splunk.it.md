# Splunk con EzyOpn

[English](splunk.md)

EzyOpn mette in Splunk i blocchi del firewall, gli allarmi e le modifiche. Nell'app li trovi in «Registro»; in Splunk puoi scriverci sopra le tue ricerche, i tuoi avvisi e i tuoi cruscotti. È anche un buon modo per impararlo: i dati sono quelli veri di casa tua.

## Per cominciare

Apri `https://INDIRIZZO:8000`, dove l'indirizzo è quello scritto alla fine dell'installazione. L'utente è `admin`, la password è quella che hai scelto. Il browser avvisa del certificato, perché è fatto in casa.

L'app «EzyOpn» ha sette cruscotti: rete di casa, mappa degli attacchi, scheda di un attaccante, scheda di un dispositivo, trappola, novità, accessi a OPNsense. Toccando un indirizzo o un dispositivo si apre la sua scheda. Sotto ogni riquadro, la lente apre la ricerca che lo disegna: leggerle è il primo esercizio.

- **Indice:** `ezyopn`. Ogni ricerca comincia con `index=ezyopn`.
- **Tipo di evento:** `kind`, che vale `blocks`, `passes`, `alarms`, `changes`, `trap` o `console`.
- **Campi utili:** `src`, `src_host` (il nome del dispositivo), `src_zone` (`home` o `internet`), `dest`, `dest_port`, `transport`, `action`, `rule_name`, `message`.

Sono i nomi del CIM, lo standard di Splunk: li ritrovi al lavoro. Restano validi anche quelli originali, come `source.ip`; se hanno un punto, dentro `eval` e `where` vanno tra apici singoli.

**Avvisi e rapporti.** In Alerts ce ne sono dieci pronti, spenti: indirizzo segnalato da MISP, porta molto cercata, contatti a intervalli regolari, OPNsense cambiato a mano, scansione di porte, scansione divisa tra vicini, dispositivo fuori dalla sua media, picco improvviso, agente AI o qualcuno di casa nella trappola, nessun evento. Accendi quelli che vuoi con Edit, Enable; quando scattano li trovi in Activity, Triggered Alerts. In Reports ci sono cinque ricerche già scritte.

**Contatti regolari, ma innocui.** L'avviso «Regular contacts» trova chi ritenta sempre lo stesso indirizzo, come fanno i malware e anche tanti programmi normali. Quelli che riconosci si escludono in Settings, Advanced search, Search macros, `ezyopn_expected`: per esempio `(src_host="Home Assistant" dest_port=8443)`. Escludi il meno possibile.

**Sul telefono.** Gli avvisi arrivano entro un minuto o due con le notifiche di EzyOpn, se le hai accese. Quello della trappola no, perché EzyOpn avvisa già da sé. Per i tuoi avvisi: Add Actions, «Phone (EzyOpn)»; il messaggio può contenere campi, come `$result.src$`. Al massimo dodici all'ora. Se è EzyOpn a essere spento, non può avvisarti. Per provare, cerca:

```
| makeresults | eval prova="funziona" | table prova | sendalert ezyopn
```

**La trappola.** Arriva un evento per visita, qualche minuto dopo che è finita: chi era, servizi toccati, falle provate, esche aperte, impronte. I testi degli attaccanti e le password provate non arrivano.

## La licenza

Le condizioni sono di Splunk e possono cambiare: qui c'è solo un riassunto.

| Licenza | Quanto dura | Cosa cambia |
|---|---|---|
| Prova | 60 giorni, parte da sola | Tutto acceso |
| Dev/Test personale | 6 mesi, rinnovabile | Tutto acceso, fino a 50 GB al giorno. Solo per chi lavora in un'azienda cliente di Splunk |
| Developer | Vedi le sue condizioni | Tutto acceso, 10 GB al giorno. Per sviluppare e provare contenuti per Splunk |
| Free | Senza scadenza | 500 MB al giorno, senza password e senza avvisi |

Finita la prova, le ricerche si fermano finché non scegli un'altra licenza, in Settings, Licensing. EzyOpn te lo ricorda due settimane prima, nella pagina Stato. Con la Free chiunque sia in casa apre Splunk da amministratore. [Tipi di licenza](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.4/configure-splunk-licenses/types-of-splunk-enterprise-licenses), [Dev/Test personale](https://www.splunk.com/en_us/resources/personalized-dev-test-licenses.html).

## Dieci esercizi

Provali prima di aprire la soluzione. Scegli «Last 24 hours», se non è detto altro.

**1. Quanti eventi di ogni tipo?**

<details><summary>Soluzione</summary>

```
index=ezyopn | stats count by kind
```
</details>

**2. Quali dispositivi sono stati bloccati di più?**

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks src_host=* | top limit=10 src_host
```
</details>

**3. Quali porte provano da Internet?** Serve scartare gli indirizzi di casa: c'è un campo che li distingue.

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks src_zone=internet
| top limit=15 dest_port
```
</details>

**4. Chi prova tante porte diverse?** È il segno di una scansione.

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks
| stats dc(dest_port) as porte, count by src
| where porte > 10
| sort - porte
```
</details>

**5. L'andamento ora per ora, un colore per tipo.**

<details><summary>Soluzione</summary>

```
index=ezyopn | timechart span=1h count by kind
```
</details>

**6. Lo stesso, ma in un istante.** `tstats` legge solo l'indice. Confronta i tempi con «Job», «Inspect job».

<details><summary>Soluzione</summary>

```
| tstats count where index=ezyopn by _time span=1h kind
| timechart span=1h sum(count) by kind
```
</details>

**7. Da quali paesi arrivano?**

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks
| iplocation src
| where isnotnull(Country) AND Country != ""
| top limit=15 Country
```
</details>

**8. Chi torna tutti i giorni?** Usa «Last 7 days».

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks
| bin _time span=1d as giorno
| stats dc(giorno) as giorni, count by src
| where giorni >= 5
| sort - giorni, - count
```
</details>

**9. Un dispositivo fa qualcosa di insolito?** Confronta ogni ora con la sua media. Usa «Last 7 days».

<details><summary>Soluzione</summary>

```
index=ezyopn kind=blocks src_host=*
| bin _time span=1h
| stats count by _time src_host
| eventstats avg(count) as media, stdev(count) as scarto by src_host
| where count > media + 3 * scarto AND count > 20
| sort - count
```
</details>

**10. Trasforma l'esercizio 9 in un avviso.** «Save As», «Alert», ogni ora, quando i risultati sono più di zero. Con la licenza Free gli avvisi non ci sono.

## Studiare per la certificazione

Splunk ha [corsi gratuiti](https://www.splunk.com/en_us/training/free-courses/overview.html) da seguire quando vuoi. Il primo esame è Splunk Core Certified User, poi Core Certified Power User. Gli esercizi da 1 a 6 riguardano il primo, gli altri vanno verso il secondo.

## Parlarci con Claude

Splunk ha un suo server MCP, un'app da installare: Claude scrive le ricerche e legge i risultati.

1. In Splunk: Apps, Find More Apps, cerca **Splunk MCP Server** e installala con il tuo account splunk.com.
2. Nella shell di Proxmox: `bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- it claude splunk`. Crea l'utente `claude`, che legge solo l'indice `ezyopn`, e riavvia Splunk.
3. Segui i due passi che stampa: un token creato nell'app, e un comando per il computer con Claude.

Ciò che Claude legge arriva ad Anthropic: indirizzi, nomi dei dispositivi, blocchi, allarmi e modifiche. I siti visitati in Splunk non ci sono. Il token vale come una password. Il [ponte](../tools/splunk-mcp.py) riconosce il certificato di Splunk dalla sua impronta, senza spegnere il controllo.

## Attenzione

- **Mai verso Internet.** Dentro ci sono indirizzi, nomi dei dispositivi e abitudini di casa. Da fuori, passa dalla VPN.
- **Limite giornaliero.** Se aggiungi altri dati, controlla in Settings, Licensing di restare sotto il limite.
- **Cosa non toccare.** L'app «EzyOpn» si riscrive a ogni aggiornamento: per cambiare il cruscotto, clonalo. Non cancellare l'utente `ezyopn`, che l'app usa per leggere.
