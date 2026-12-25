# MSTR-EDL

Blocklisten: ASNs, IPs und Domains für Firewalls und DNS-Filter.

Eigene Blocklisten, täglich per GitHub Action gebaut. Ohne Gewähr, Nutzung auf eigenes Risiko.

| Datei | Inhalt | Einsatz |
|---|---|---|
| `edl/hoster-ipv4.txt` | Netze von Hosting-Anbietern | **Nur eingehend**, vor eigenen Diensten |
| `edl/ioc-ip.txt` | Server der Karten-Skimmer PartyLine und QuickFetch | Ein- und ausgehend |
| `edl/ioc-domain.txt` | Domains derselben Kampagnen | Domain-EDL, Subdomains einschließen |
| `edl/pihole-ioc.txt` | Dieselben Domains im Adblock-Format | Pi-hole |

> **Achtung:** `hoster-ipv4.txt` nie ausgehend sperren. Bei diesen Anbietern liegen auch unzählige normale Webseiten.

## Pflegen

Nur die Dateien in `sources/` bearbeiten, `edl/` wird automatisch erzeugt.

- `asn-block.txt`: Hoster nach AS-Nummer
- `ioc-ip.txt`, `ioc-domain.txt`: einzelne Indikatoren
- `never-block.txt`: Schutzliste, landet nie in einer EDL

Das Repo ist öffentlich: keine eigenen IPs, Hostnamen oder Logs eintragen.

## Schutz vor kaputten Listen

Der Lauf bricht ab und lässt die alten Listen stehen, wenn eine Liste leer wäre, ein Eintrag ungültig ist, die Hoster-Liste um mehr als die Hälfte schrumpft oder es über 15.000 IP-Einträge werden.

Lokal testen: `python3 scripts/build_edl.py`

## Quellen und Lizenz

- IP address data powered by [IPLocate.io](https://www.iplocate.io), [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). `edl/hoster-ipv4.txt` ist daraus abgeleitet (nach ASN gefiltert, Netze zusammengefasst) und steht unter derselben Lizenz.
- Indikatoren: [Guardio Labs](https://guard.io/labs/partyline---the-card-skimming-crew-behind-papercut-on-300-payment-pages), [Sansec](https://sansec.io/research/quickfetch-supply-chain-attacks), [Jscrambler](https://jscrambler.com/blog/card-skimming-off-the-record/)
