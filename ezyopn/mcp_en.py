"""The MCP server in English: names of tools, fields and choices. The Italian names keep working when a client calls them."""
from . import lang

TOOLS = {"leggi_stato": "read_status", "leggi_dispositivi": "read_devices", "leggi_dispositivo": "read_device", "leggi_allarmi": "read_alarms", "leggi_regole": "read_rules", "leggi_sicurezza": "read_security", "leggi_protezione": "read_protection",
         "leggi_linea": "read_line", "leggi_omada": "read_omada", "leggi_telefono": "read_phone", "leggi_eventi_wifi": "read_wifi_events", "leggi_wifi_dispositivo": "read_device_wifi", "leggi_registro": "read_log", "leggi_trappola": "read_trap", "leggi_proposte": "read_proposals", "leggi_aggiornamenti": "read_updates", "scrivi_nomi": "write_names", "proponi_pausa": "propose_pause",
         "proponi_regola": "propose_rule", "proponi_blocco": "propose_block", "proponi_rimozione_regola": "propose_rule_removal"}
BACK = {v: k for k, v in TOOLS.items()}
# fields and choices a client sends: they must be unique, because they are read back
ARGS = {"dispositivo": "device", "dispositivi": "devices", "testo": "text", "tipo": "type", "ore": "hours", "salta": "skip", "nomi": "names", "nome": "name", "motivo": "reason", "azione": "action", "minuti": "minutes", "verso": "to", "rete": "network",
        "rete_destinazione": "to_network", "indirizzi": "addresses", "indirizzo": "address", "porte": "ports", "giorni": "days", "dalle": "from", "alle": "until", "regola": "rule"}
CHOICES = {"tipo": {"blocchi": "blocks", "consentiti": "allowed", "allarmi": "alarms"}, "azione": {"pausa": "pause", "blocco": "block", "libera": "release", "blocca": "block", "consenti": "allow"}, "verso": {"internet": "internet", "rete": "network", "indirizzi": "addresses"}}
FIELDS = {**ARGS, **dict(x.split(":") for x in """MB_inviati:MB_uploaded MB_inviati_24h:MB_uploaded_24h MB_scaricati:MB_downloaded MB_scaricati_24h:MB_downloaded_24h accesa:on accesi:on acceso:on agenti_ai:ai_agents allarmi:alarms allarmi_aperti:open_alarms
altro_indirizzo:other_address avviso:alert versione_nuova:new_version compatibilita:compatibility controlli:checks a_posto:ok incompleto:incomplete aperta_da_internet:open_from_internet aperto_da_internet:opened_from_internet apparecchi:devices azioni:actions banda:band bloccati_24h:blocked_24h bloccati_adesso:blocked_now canale_occupato_percento:channel_busy_percent canali:channels
categorie:categories cercavano_servizi_ai:looking_for_ai_services chi_e:who chiusa_nel_recinto:closed_in_the_fence collegato:connected collegati:connected cosa:what da:from da_casa:from_home da_internet:from_internet da_rivedere:to_review dal_piu_recente:most_recent_first
dettaglio:detail dove:where elenchi:lists errore:error errori:errors esce_dalla_vpn:goes_out_through_vpn esche:baits esclusi_dal_wifi:excluded_from_wifi esito:outcome eventi_7_giorni:events_7_days eventi_della_trappola_7_giorni:trap_events_7_days
eventi_nel_periodo:events_in_period falle_del_momento:flaws_of_the_moment fermati_dal_firewall:stopped_by_the_firewall fine:end fino_a:until firme:signatures firme_aggiornate:signatures_updated funzione:feature funzioni:features giorni_di_blocco:block_days giudizio:verdict gruppi:groups
in_corso:in_progress in_pausa:paused indirizzi_che_la_provano:addresses_trying_it indirizzo:address inizio:start interruzioni:outages intoccabile:untouchable letto:read_at linea_giu:line_down livello:level minuti_usati_oggi:minutes_used_today modalita:mode modello:model
modifiche_attive:changes_enabled motivi:reasons motori:engines nella_mezzora_prima:in_the_half_hour_before nella_trappola:in_the_trap nome_da:name_from non_mostrati:not_shown numeri:numbers numero:number paese:country piu_attivi:most_active porta:port
probabili_agenti_ai:probable_ai_agents produttore:manufacturer programmi_riconosciuti:programs_recognised proposta:proposal protezione:protection qualita:quality quando:when regole:rules reti:networks scudo:shield segnalato:flagged segnalato_da_te:reported_by_you
segnale_dBm:signal_dBm segnale_debole:weak_signal segni:signs sette_giorni:seven_days stato:state stessa_marca_gia_in_casa:same_brand_already_at_home suricata_attivo:suricata_active tentativi:attempts tipo_probabile:probable_type traffico_24h:traffic_24h
ultima_volta:last_time ultimi:latest versione:version via_cavo:wired virustotal_sugli_attaccanti:virustotal_on_attackers visite:visits visto:seen volte:times volte_usata:times_used file:file attaccanti:attackers riconosciuti:known incerti:uncertain sconosciuti:unknown
adesso:now canale:channel collegamenti_finiti:past_connections dal:since eventi:events eventi_parziali:partial_events Mbps_dal_dispositivo:Mbps_from_device Mbps_verso_il_dispositivo:Mbps_to_device risparmio_energetico:power_saving segnale_rumore_dB:signal_to_noise_dB
storico_vuoto:empty_history conservato_dal_controller:kept_by_the_controller elenco:list righe_totali:total_rows righe_ricevute:rows_received di_altri:of_others senza_data:without_date troppo_vecchie:too_old campi:fields
da_controllare:to_check segnalati:reported segnalazioni_accese:reports_on""".split())}
NAMES = {"nome", "ip", "file", "modello", "rete", "indirizzo", "produttore", "access_point"}  # written by people or devices: never translated


def out(x, skip=False):
    if isinstance(x, dict): return {FIELDS.get(k, k) if isinstance(k, str) else k: out(v, k in NAMES and isinstance(v, str)) for k, v in x.items()}
    if isinstance(x, (list, tuple)): return [out(v, skip) for v in x]
    return x if skip else lang.tr(x)


def schema(s, name=None):
    """The same schema with English fields, choices and descriptions."""
    s = dict(s)
    if "description" in s: s["description"] = lang.tr(s["description"])
    if "enum" in s: s["enum"] = [CHOICES.get(name, {}).get(v, v) for v in s["enum"]]
    if "properties" in s: s |= {"properties": {ARGS.get(k, k): schema(v, k) for k, v in s["properties"].items()}, "required": [ARGS.get(k, k) for k in s.get("required", [])]}
    if "items" in s: s["items"] = schema(s["items"])
    return s


def args(given, s):
    """What the client sent, back to the names the server uses. Italian names are accepted too."""
    if not isinstance(given, dict): return given
    r = {}
    for k, p in s.get("properties", {}).items():
        v = given.get(ARGS.get(k, k), given.get(k))
        if v is None: continue
        if isinstance(v, str) and "enum" in p: v = next((i for i in p["enum"] if CHOICES.get(k, {}).get(i) == v), v)
        if isinstance(v, list) and p.get("items", {}).get("properties"): v = [args(y, p["items"]) for y in v]
        r[k] = v
    return r
