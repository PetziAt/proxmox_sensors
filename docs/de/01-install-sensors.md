# 🌡️ Schritt 1: Hardware-Sensoren und Sidecar

Diese Anleitung bereitet einen Proxmox-VE-Knoten für Hardwaredaten vor, die nicht über die Standard-Proxmox-API verfügbar sind. V5 nutzt den Sidecar unter anderem für Temperaturen, Speicherinformationen, Mounts und SMART und stellt zusätzlich **Sidecar Status** bereit.

## 1. Pakete installieren
```bash
apt update && apt install lm-sensors smartmontools -y
```
`lm-sensors` liefert unterstützte CPU-, Mainboard-, Chipsatz-, VRM- und Lüfterdaten; `smartmontools` SMART-Daten für HDD, SSD und unterstützte NVMe-Geräte.

## 2. Sensoren erkennen
```bash
sensors-detect
```
Folge dem Assistenten und aktiviere die für deine Hardware passenden Module. Werden Einträge für `/etc/modules` angeboten, stelle sicher, dass die benötigten Module für Neustarts gespeichert werden.

## 3. Prüfen
```bash
sensors
```
Bei Intel-Systemen mit `coretemp` kann bei Bedarf getestet werden:
```bash
modprobe coretemp
sensors
```
`coretemp` nicht auf Systemen erzwingen, die einen anderen Treiber verwenden.

## 4. Sidecar installieren

Führe den folgenden Befehl auf jedem PVE/PBS-Host aus, auf dem du den Hardware-Sidecar installieren möchtest:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Javisen/proxmox_sensors/main/scripts/install-sidecar.sh)
```

Während der Installation wirst du aufgefordert, die IP-Adresse(n) deiner Home-Assistant-Instanz(en) einzugeben. Mehrere IP-Adressen können durch Kommas getrennt angegeben werden.

Nur die angegebenen IP-Adressen dürfen auf den Hardware-Sidecar zugreifen.

> **Hinweis:** Wenn der Sidecar bereits installiert ist, führe denselben Befehl erneut aus, um die bestehende Installation zu aktualisieren und die autorisierten Home-Assistant-IP-Adressen zu konfigurieren.

### Optionale Updates

Der Installer stellt zwei Fragen. Beide Optionen sind **standardmäßig deaktiviert**, ein erneuter Lauf schlägt deine bisherigen Antworten vor:

- **Automatische Updates**: Der Node sucht einmal täglich zu einer zufälligen Zeit nach einem neuen Release.
- **Updates aus Home Assistant**: Das Gerät des Nodes bekommt in Home Assistant eine Sidecar-Update-Entität mit Installieren-Knopf, siehe [unten](#updates-aus-home-assistant).

Voraussetzung ist Proxmox VE 8 oder PBS 3 oder neuer (OpenSSL 3). Beide Optionen erscheinen, sobald das Projekt sein erstes signiertes Release veröffentlicht hat. Bis dahin richtet der Installer nur die Überwachung ein.

Beide nutzen denselben Updater, `/usr/local/sbin/pve-sensors-update`. Er:

- installiert nur das Release aus dem [offiziellen Release-Manifest](https://github.com/Javisen/proxmox_sensors/blob/main/scripts/sidecar-update-manifest.json), das eine gültige Signatur des Release-Schlüssels haben muss, und macht nie ein Downgrade. Ein Sidecar mit unbekannter Version (z. B. ein Entwicklungs-Build) bleibt unangetastet;
- prüft die SHA-256 jeder Datei, bevor er etwas ändert;
- aktualisiert das ganze Paket zusammen: Monitoring-API, den Updater selbst, den optionalen HTTPS-Dienst und deren systemd-Units. Fehlende oder veränderte Dateien werden repariert;
- lässt `sidecar.conf` und `pve-sensors.service` unverändert;
- startet den Sidecar neu und prüft, ob er die neue Version meldet und 15 Sekunden ohne Neustart läuft. Falls nicht, werden alle Dateien aus `/var/lib/pve-sensors-update/backup/` wiederhergestellt;
- schließt ein unterbrochenes Update (z. B. durch einen Reboot) beim nächsten Boot oder Lauf ab oder macht es rückgängig, auch bei der ersten Installation;
- installiert ein Release, das auf diesem Node fehlgeschlagen ist, nicht erneut. Jeder tägliche Lauf endet dann mit `1`, bis ein anderes Release erscheint, damit das Problem sichtbar bleibt. `--force` und der Knopf in Home Assistant versuchen es trotzdem.

Die Monitoring-API aktualisiert sich nie selbst. Das Update läuft im separaten `pve-sensors-update.service`, der nach `/usr/local/bin`, `/usr/local/sbin` und `/etc/systemd/system` schreiben darf. Um nach einem Update die laufende Version zu prüfen, fragt der Updater `GET /health?compat=1` vom Node selbst ab. Das ist die einzige Anfrage, die der Sidecar von einer Loopback-Adresse (`127.0.0.0/8`) ohne Eintrag in `ALLOWED_IPS` annimmt. Sie liefert nur Version und Fähigkeiten und liest weder Sensoren noch Datenträger.

Nützliche Befehle:

```bash
pve-sensors-update --check   # zeigt den Zustand, ändert nichts (Exit 0 auch bei verfügbarem oder unterbrochenem Update)
pve-sensors-update --force   # jetzt aktualisieren, auch wenn deaktiviert; versucht auch ein zuvor fehlgeschlagenes Release erneut
pve-sensors-update --resume  # nur ein unterbrochenes Update abschließen oder rückgängig machen
journalctl -u pve-sensors-update.service   # Update-Protokoll
systemctl list-timers pve-sensors-update.timer   # nächster geplanter Lauf
```

Exit-Codes: `0` aktuell, aktualisiert oder ein Nicht-Release-Build unverändert gelassen; `1` Update abgebrochen (z. B. ungültige Signatur, falsche Prüfsumme) oder zurückgerollt; `2` Rollback fehlgeschlagen, oder Dateien wurden während eines Updates von Hand geändert (der nächste Lauf versucht es erneut; Node mit dem Installer reparieren); `3` vorübergehendes Problem, etwa eine nicht erreichbare Release-Quelle oder ein laufender Installer (wird beim nächsten Lauf erneut versucht und nicht als Fehler gewertet). Bleibt die Release-Quelle 7 Läufe in Folge unerreichbar, endet der Lauf mit `1`, damit das Problem in `systemctl --failed` sichtbar wird. `--check` prüft nur: Exit `0` heißt, die Prüfung hat funktioniert, nicht, dass der Sidecar aktuell ist. Das steht in der Ausgabe.

Seinen Zustand (Sicherung, abgelehnte Releases, ein unterbrochenes Update) hält der Updater in `/var/lib/pve-sensors-update/`, nur für root lesbar. Der Installer ersetzt auch einen Entwicklungs-Build oder ein zuvor fehlgeschlagenes Release und repariert ein Update, das sich weder abschließen noch rückgängig machen ließ. Eine neuere Version behält er und übernimmt nur deine Einstellungen. Um bewusst das ältere stabile Release zu installieren, lösche vorher `/usr/local/bin/pve-sensors-api.py`.

**Proxy:** systemd-Dienste lesen keine Proxy-Einstellungen aus apt oder `/etc/environment`. Erreicht der Node das Internet nur über einen Proxy, trage ihn für den Update-Dienst ein:

```bash
systemctl edit pve-sensors-update.service
# [Service]
# Environment=https_proxy=http://proxy.example:3128
```

Um eine Option später ein- oder auszuschalten, führe den Installer erneut aus.

**Vertrauensmodell:** Releases sind mit einem privaten Schlüssel signiert, der nicht im Repository liegt. Der Installer speichert den passenden öffentlichen Schlüssel beim ersten Lauf als `/etc/proxmox-sensors/update-public.pem`. Danach akzeptiert der Node nur noch Releases mit diesem Schlüssel, selbst wenn das Repository kompromittiert wäre. Wer den Installer startet, vertraut dabei immer dem Repository, wie bei jedem Script von dort. Kündigt das Projekt einen neuen Schlüssel an, lösche diese Datei und führe den Installer erneut aus. Wenn du künftigen Releases nicht automatisch vertrauen möchtest, lass automatische Updates deaktiviert.

### Updates aus Home Assistant

Mit dieser Option startet der Installer einen zweiten Dienst, `pve-sensors-control.service`, auf Port 9443 (frei wählbar). Er ist von der Überwachung auf Port 9000 getrennt:

- nur HTTPS, mit einem Zertifikat, das auf dem Node erzeugt und automatisch erneuert wird;
- antwortet nur den Adressen in `ALLOWED_IPS`, mindestens eine davon muss IPv4 sein. Der Dienst selbst lauscht nur auf IPv4;
- läuft ohne Root-Rechte und kann ein Update nur anfordern. Was installiert wird, entscheidet allein der Updater;
- jede Anfrage ist mit einem Geheimnis authentifiziert, das beim Koppeln einmalig ausgetauscht wird.

**Home Assistant koppeln:**

1. Der Installer zeigt einen Einmal-Code an, der mit `pes-sidecar://` beginnt. Er gilt 10 Minuten.
2. Öffne in Home Assistant **Einstellungen → Geräte & Dienste → Proxmox Extended Sensors**, dort die Optionen des PVE-Eintrags dieses Nodes und wähle **Sidecar-Updater koppeln**. In den Optionen eines CLUSTER-Eintrags wählst du zusätzlich den Node aus. Ein Code von einem Node mit anderem Namen wird abgelehnt. Heißen mehrere deiner Nodes gleich, zum Beispiel `pve`, achte selbst auf den richtigen.
3. Füge den Code ein.

Das Gerät des Nodes hat danach eine Entität **Sidecar-Update**. Sie zeigt ein laufendes Update und nach einem Fehlschlag den Grund. Der Sensor **Sidecar Update** bleibt, wie er ist.

```bash
pve-sensors-control-setup pair     # neuer Einmal-Code
pve-sensors-control-setup rotate   # Geheimnis ersetzen; Home Assistant muss neu gekoppelt werden
systemctl status pve-sensors-control.service
```

- **Entität nicht verfügbar** oder die Adresse des Nodes hat sich geändert: Falls nötig den Installer erneut ausführen, einen neuen Code erzeugen und in den Optionen **Sidecar-Kopplung erneuern** wählen.
- **Node neu installiert:** Zuerst **Sidecar-Kopplung entfernen** wählen, dann neu koppeln.
- **Nicht mehr verwenden:** Kopplung in Home Assistant entfernen und den Installer erneut mit `n` ausführen.

PBS-Nodes können automatische Updates nutzen, haben aber keine Update-Entität in Home Assistant.

## 5. Sidecar prüfen

Überprüfe den Status des Sidecar-Dienstes:

```bash
systemctl status pve-sensors.service
```

Der Dienst sollte als `active (running)` angezeigt werden.

## 6. Verhalten bei Sidecar-Ausfall
V5 behält nach Möglichkeit die letzten gültigen Hardwarewerte. **Sidecar Status** zeigt pro PVE-Knoten den Zustand von Memory, Mounts, Sensors und SMART als `ok`, `degraded`, `error` oder `unknown`.

Weiter: [02. Proxmox-Benutzer und Berechtigungen](02-proxmox-config.md)
