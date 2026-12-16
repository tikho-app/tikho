# Tikho (intern CIPHER)

Anonymer, Ende-zu-Ende-verschlüsselter Messenger im Browser und als iOS-App. Kein Konto, keine Telefonnummer, keine Cookies; anonym gegenüber den Kontakten, nicht gegenüber dem Server (er sieht Verbindungsdaten und ohne Tor die IP-Adresse). Quick Rooms speichern nichts auf dem Gerät; gespeicherte Chats liegen verschlüsselt im Tresor auf dem Gerät, Offline-Nachrichten verschlüsselt im Postfach des Servers. Der Server sieht keine Inhalte, aber Metadaten (wer wann mit welchem Raum spricht; siehe «Was der Server sieht»). Eingeladen wird per QR-Code oder Einmal-Link.

## Starten

```bash
npm install
npm start            # http://127.0.0.1:8787 (Entwicklungsmodus)
PORT=8797 npm start  # anderer Port
```

**Onion-Adresse (live):** `http://ttfa4sj3sl6iwh73hgk35lfytb7qnst6p3jg446dh2ket57ryxtpa7yd.onion` (nur im Tor Browser). Der Tor-Dienst läuft auf demselben Server neben der Domain und leitet auf einen eigenen Port (`ONION_PORT`). Dort zählt nie ein `X-Real-IP`-Kopf, und alle Tor-Besucher teilen sich ein gemeinsames Kontingent. Die Domain sendet `Onion-Location`, deshalb bietet der Tor Browser die Onion-Fassung von selbst an.
- Über die Onion-Adresse sind Website und App eine Herkunft. Die Chat-Liste dort ist ein eigener Tresor; vorhandene Chats holt man mit «Link to my other device».
- Anrufe gehen im Tor Browser nicht: er schaltet WebRTC ab. Nachrichten funktionieren.
- Der Onion-Schlüssel liegt auf dem Server unter `/var/lib/tor-cipher/cipher/`. Wer ihn hat, kann die Adresse übernehmen.

Betrieb mit eigener Domain hinter HTTPS oder nur als Onion-Dienst. Ohne HTTPS (oder localhost / .onion) stellt der Browser keine Web-Crypto-API bereit, und die App bricht ab.

Benötigt einen aktuellen Browser mit X25519 in Web Crypto: Chrome/Edge ab 133, Safari ab 17, Firefox ab 130.

## Bedienung

1. **Raum erstellen.** Name wählen, optional ein Raum-Passwort, «Neuen Raum erstellen».
2. **Einladen per QR-Code oder Einmal-Link.** Der Code erscheint sofort und verschwindet nach 90 Sekunden oder sobald jemand beitritt. Die andere Person scannt ihn mit der normalen Handykamera. Wer nicht scannen kann, kann den Link kopieren oder teilen; dann liegt er als Text in der Zwischenablage bzw. im gewählten Dienst, und wer ihn zuerst benutzt, kommt hinein (siehe «Einmal-Einladungen»).
3. **Sicherheitscode vergleichen.** Pro Paar zeigt die App 60 Ziffern (30 pro Person, Liste über die Zahl oben rechts). Vergleicht sie mündlich und tippt dann «Als geprüft markieren». Ein kurzes Kennzeichen daraus steht neben jeder Nachricht dieser Person, geprüfte mit ✓.
4. **Schreiben.** Nachrichten können sich nach der gewählten Zeit löschen (30 s, 5 min, 1 h; in gespeicherten Chats standardmässig aus).
5. **Panik** (oder zweimal `Esc`): Im Quick Room löscht sie die Schlüssel aus dem Speicher und schliesst die Seite. In gespeicherten Chats sperrt sie nur hart (danach nur mit Passphrase); Tresor und Verlauf bleiben auf dem Gerät. Löschen geht in den Einstellungen («Erase all chats on this device») oder mit der Notfall-Passphrase.

## Chat-Liste (gespeicherte Chats, Entsperren per Passphrase oder Face ID)

Wahlweise: «Quick room» wie bisher (nichts gespeichert) oder CIPHER auf dem Gerät einrichten.

- **Tresor auf dem Gerät (IndexedDB).** Ein zufälliger 256-Bit-Tresorschlüssel verschlüsselt jeden Eintrag mit AES-256-GCM (an den Eintrag gebunden). Der Tresorschlüssel liegt nur eingewickelt vor: unter der Passphrase (PBKDF2-SHA-256, 600 000 Runden, mind. 10 Zeichen) und optional unter einem Passkey mit PRF-Erweiterung (Face ID, Touch ID, Fingerabdruck). Je nach Plattform genügt für den Passkey auch der Gerätecode, und ein im iCloud- oder Google-Schlüsselbund synchronisierter Passkey öffnet den Tresor auch auf anderen Geräten dieses Kontos; wer das nicht will, lässt Face ID im Browser aus (die iOS-App nutzt stattdessen einen Schlüsselbund-Eintrag nur mit Biometrie, siehe «Face ID in der iOS-App»). Einschalten verlangt die Passphrase; einzige Ausnahme ist das Angebot direkt nach dem Einrichten (höchstens 2 Minuten). Ohne Passphrase oder Passkey ist der Tresor nicht lesbar; es gibt keine Wiederherstellung.
- **Gespeichert** werden pro Chat: Raumgeheimnis, optionales Raum-Passwort, eigener Zugangsschlüssel, eigene Identität (X25519 + ML-KEM-1024), selbst gewählter Name, Namen und Prüfstatus der Kontakte. Nachrichten nur, wenn der Verlauf des Chats eingeschaltet ist (verschlüsselt im Tresor, siehe «Verlauf auf dem Gerät»); selbstzerstörende Nachrichten und «einmal ansehen» nie.
- **Gleichbleibende Identität pro Chat:** Der Sicherheitscode bleibt über Sitzungen gleich; einmal geprüfte Kontakte bleiben geprüft. Neuverbindungen innerhalb einer Sitzung lösen weiter die Rückfrage aus.
- **Mehrere Chats gleichzeitig:** Jeder Chat läuft als eigene Seite (Rahmen) derselben Herkunft mit eigener Verbindung; bis zu 12 bleiben verbunden. Die Rahmen sind nicht gegeneinander abgeschottet: Eine Script-Lücke in einem Chat beträfe alle. Dagegen stehen die strikte CSP und die reine Text-Darstellung. Ungelesene Nachrichten und eingehende Anrufe zeigt die Liste.
- **Sperren:** Taste «Lock» oder automatisch nach 5 Minuten im Hintergrund (geprüft beim Zurückkehren; während eines Anrufs oder Verknüpfens erst danach; ein offenes, unbenutztes Fenster sperrt nicht von selbst); die Seite lädt neu, alle Schlüssel verschwinden aus dem Speicher. Nur ein Fenster kann den Tresor gleichzeitig offen haben.
- **Server:** Räume aus einer Chat-Liste hält der Server dauerhaft (Datei, nur SHA-256-Hashes von Raum-Token und Zugangsschlüsseln plus Zeitpunkt der letzten Nutzung), bis 180 Tage ohne Nutzung. Räume, die nie «bewährt» wurden (siehe Server-Speicher), verfallen nach 30 Tagen. Sie überstehen Neustarts. Jedes Mitglied kann einen Quick Room beim Server zu einem gespeicherten machen; der Server hält dann dessen Hashes wie bei einem gespeicherten Chat.
- **Pausiert und blockiert bleibt gespeichert:** Wer nach einer Neuverbindung unbestätigt ist oder als mögliche Kopie blockiert wurde, bleibt es auch nach dem Sperren.
- **Zugang verloren** (Raum auf dem Server abgelaufen oder zurückgesetzt): Die Liste zeigt es. Ein neuer QR-Code eines Teilnehmers stellt den gespeicherten Chat samt Kontakten wieder her.
- **Server-Speicher:** nur Räume mit mindestens zwei Zugängen. «Bewährt» ist ein Raum, wenn sich zwei verschiedene Zugänge aus zwei verschiedenen Netzen (IPv4-Adresse, IPv6-/48) verbunden haben, oder zwei Zugänge, die sich beide nach mehr als 20 Stunden erneut verbunden haben. Ist die Tabelle voll, weichen in dieser Reihenfolge: nicht gespeicherte leere Räume, dann gespeicherte unbewährte, jeweils der am längsten unbenutzte. Bewährte gespeicherte Räume weichen erst nach 60 Tagen ohne Nutzung; ist nichts anderes da, werden neue Räume abgelehnt, und die Geräte versuchen es mit wachsendem Abstand bis 5 Minuten erneut. Abgelehnte Versuche bei voller Tabelle zählen nicht gegen die Raten. Ein Neustart setzt die 20 Stunden nicht zurück: Für unbewährte Räume speichert der Server, welcher Zugang wann zuerst kam und ob er wiederkam, aber kein Netz. Über alle Räume nimmt der Server höchstens 1,5 Millionen Zugangs-Hashes an (Speicher). Zugänge, die ein Umzug anmeldet, kosten Raum-Kontingent des Netzes (je 8 wie eine Anlage); ist die Grenze erreicht, weicht der Raum ohne Verbindung mit den meisten Zugängen, gespeicherte Chats aber erst nach 7 Tagen (unbewährt) bzw. 60 Tagen (bewährt) ohne Nutzung. Grenze: Wer viele Netze hat, kann die Tabelle und die Zugangs-Grenze weiterhin füllen; solange er seine Räume gelegentlich benutzt, sind neue Chats dann unbefristet nicht möglich; die Raten (je IP bzw. /64, je /48, je Tag, Tor gemeinsam) machen das nur langsamer und teurer. Ein IPv6-/48 ist für Angreifer billig. Die Raum-Liste wird zeilenweise (Schlusszeile mit der Anzahl, damit eine abgeschnittene Datei auffällt) atomar mit fsync und .bak geschrieben (die Sicherung beim Beenden ohne fsync).
- **Grenze (Quick Room):** Nachrichten erreichen nur, wer den Raum gerade offen hat. Gespeicherte Chats stellen über das Postfach auch an Geräte zu, die offline sind (siehe «Offline-Zustellung»).
- **Grenze:** Gespeicherte Identitäten sind dauerhaft. Wer Tresor und Passphrase eines Teilnehmers erbeutet, kann sich in dessen Chats als diese Person ausgeben, solange sie offline ist; der Sicherheitscode zeigt das nicht, weil es dieselben Schlüssel sind. Dann: Chat löschen und neu einladen.
- **Eigene Herkunft:** Die App läuft auf app.tikho.app, getrennt von der Website. Eine Schwachstelle der Website kommt so nicht an den Tresor heran. Über die Onion-Adresse und im Entwicklungsmodus gilt diese Trennung nicht.

## Mehrere Geräte (wie bei Signal)

Jedes Gerät hat in jedem Chat eigene Schlüssel. Für die Kontakte erscheinen alle Geräte einer Person als diese Person.

- **Verknüpfen:** Altes Gerät › Einstellungen › «Link a new device» zeigt einen Einmal-Link oder QR-Code. Das neue Gerät wählt «Link to my other device».
  - Das alte Gerät verlangt zuerst die Passphrase (nach 5 Fehlversuchen in dieser Abfrage harte Sperre; der Zähler gilt nur bis zum Neuladen). Das Feld bittet Passwortmanager, nicht auszufüllen; Safari und der iCloud-Schlüsselbund halten sich nicht verlässlich daran. Wer die Passphrase im Schlüsselbund speichert, schützt sie nur mit dem Gerätecode. Wer ein entsperrtes Gerät nur kurz in der Hand hat und die Passphrase nicht kennt, kann es so nicht auf ein eigenes Gerät klonen.
  - Der Link enthält einen Hash der Identität des alten Geräts. Das neue Gerät spricht daher nachweislich mit dem alten. Der 6-stellige Code, den man am alten Gerät eintippt, stammt seit dem 16.12.2026 aus dem geheimen Schlüsselmaterial dieses einen Kanals: Ein Server mit abgefangenem Link kann sich auch gegenüber dem alten Gerät nicht mehr mit einer passend gesuchten Identität dazwischenschalten (vorher hing der Code nur an öffentlichen Schlüsseln und liess sich in Minuten erzwingen). Beide Geräte brauchen dafür den neuen Stand.
  - Das alte Gerät gibt erst frei, wenn dort der 6-stellige Code des neuen Geräts eingetippt wurde.
  - Das neue Gerät bestätigt danach, dass es die Chats übernehmen will.
  - Pro Chat gehen Ende-zu-Ende verschlüsselt hinüber: Raumschlüssel, Raum-Passwort, ein frisches Zutritts-Ticket, Namen, Prüfungen, pausierte und blockierte Kontakte, die Admin-Liste, die Geräte-Zuordnung und ein Einmal-Token.
  - Dazu einmal der Tresor-Kopf (die mit der Passphrase verpackte Prüfgrösse), nicht der Tresorschlüssel. Das neue Gerät prüft damit die Passphrase, die man dort eintippt, und legt einen eigenen Tresorschlüssel an. Jedes Gerät hat also seinen eigenen Schlüssel; eine spätere Änderung der Passphrase gilt nur auf dem Gerät, auf dem sie geändert wurde. Wer den Tresor-Kopf hat, kann die Passphrase damit offline raten. Die Notfall-Passphrase wird nicht übertragen und muss je Gerät eingerichtet werden.
- **Gruppen:** Zwei Identitäten gelten für einen Kontakt nur als dieselbe Person, wenn beide das über ihren eigenen Ende-zu-Ende-Kanal bestätigen (gegenseitige Geräte-Listen). Geprüft heisst dann: über ein verknüpftes Gerät geprüft. Blockierte Geräte zählen nicht. Pausierte Geräte bekommen nichts zugestellt, gehören aber weiter zur Person (auch bei Admin-Rechten). Admin-Befehle (Admins ändern, Entfernen, Umzug) von einem pausierten Gerät werden vorgemerkt und erst ausgeführt, wenn man dessen Neuverbindung bestätigt. Grenze: Sie laufen dann ohne Altersprüfung und ohne eigene Anzeige, auch ein Entfernen.
- **Stammbaum:** Das Gerät, das ein anderes verknüpft hat, ist dessen Elternteil. Das gilt erst, wenn beide es erklären; das erste bestätigte Paar bleibt.
- **Entfernen:** Nur Vorfahren dürfen ein Gerät entfernen. Ein gestohlenes, entferntes Gerät kann seine Besitzer-Geräte also nicht sperren. Ausnahme: Ist das gestohlene Gerät selbst ein Vorfahre (etwa das erste Gerät), kann es die anderen bei den Kontakten sperren; dann den Chat neu einladen. Entfernungen gehen nur über die Live-Verbindung, nicht über das Postfach: Ein Kontakt erfährt davon erst, wenn er gleichzeitig mit dem entfernenden Gerät online ist.
- **Grenzen:**
  - Auf den Geräten speichert Tikho Nachrichten nur im verschlüsselten Verlauf, falls er für den Chat eingeschaltet ist. Ein Gerät, das offline war, holt beim nächsten Öffnen ab, was in seinem Postfach liegt (siehe «Offline-Zustellung»).
  - Ein Kontakt erkennt ein neues Gerät erst, wenn er einmal gleichzeitig mit dem alten Gerät online war.
  - Ein entferntes Gerät behält, was es schon empfangen hat, und den Raumschlüssel. Die Kontakte verschlüsseln nur nicht mehr an seinen Schlüssel.
  - Ein Kontakt kann ein über die Gruppe geprüftes Gerät nicht einzeln zurückstufen, nur pausieren oder blockieren, wenn es sich verdächtig verhält.

## Selbstzerstörung ab dem Lesen

- Die Zeit (30 s, 5 min, 1 h) läuft bei jedem Empfänger erst, wenn er die Nachricht gelesen hat: mindestens zur Hälfte auf dem Bildschirm, App im Vordergrund. Ein geschlossener Chat zählt nicht als gelesen.
- In Gruppen gilt das für jeden einzeln. Die eigene Kopie des Absenders läuft ab dem Senden.
- Ungelesene selbstzerstörende Nachrichten verschwinden spätestens nach 24 Stunden. Selbstzerstörende Nachrichten und «einmal ansehen» kommen nie in den gespeicherten Verlauf.
- Grenze: Ein Empfänger kann vor dem Ablauf einen Screenshot machen. Das verhindert keine App.

## Bilder und Dateien

- Bis 10 MB pro Datei. Übertragen in Stücken zu 28 KB über die bestehende Ratchet: jedes Stück pro Empfänger einzeln versiegelt wie eine Textnachricht; offline über die Postfach-Verschlüsselung (siehe «Offline-Zustellung»).
- Am Ende prüft der Empfänger die SHA-256 der ganzen Datei. Fehlende oder falsche Stücke verwerfen die Datei, zusätzliche werden ignoriert. Bricht eine Übertragung aus dem Postfach ab (Neustart, 10 Minuten), ist die Datei verloren.
- Bilder werden auf dem Gerät des Absenders neu kodiert (JPEG, höchstens 2048 px). Dabei fallen EXIF-Daten, Standort und Kameradaten weg.
- Angezeigt werden nur Bilder, deren Dateisignatur JPEG ist (Tikho verschickt Fotos immer als JPEG). PNG, WebP und alle anderen Dateien lassen sich nur herunterladen, nie in der App öffnen: eine eingeschleuste HTML- oder SVG-Datei kann so keinen Code in CIPHER ausführen.
- Im Quick Room wird nichts gespeichert, der Empfänger muss online sein. In gespeicherten Chats gehen Dateien bis 5 MB auch ins Postfach (höchstens 7 Tage), grössere nur an Anwesende; mit eingeschaltetem Verlauf liegen sie verschlüsselt im Tresor. In Gruppen wird jede Datei pro Person einzeln verschlüsselt, das dauert entsprechend länger (höchstens 10 Stücke pro Sekunde, wegen der Server-Begrenzung).
- Limits beim Empfang: höchstens 3 Dateien gleichzeitig pro Person, 40 MB insgesamt, 10 Minuten pro Übertragung.

## Antworten, Reaktionen, Löschen

Jede Nachricht trägt eine zufällige ID (128 Bit). Lange drücken (Rechtsklick am Computer) öffnet das Aktionsblatt: Reaktion, Antworten, Kopieren, Löschen. Nach rechts wischen antwortet.

- Eine Antwort zitiert Name und Ausschnitt (höchstens 120 Zeichen). Der Absender schickt das Zitat mit; der Empfänger prüft nicht, ob es wörtlich stimmt.
- «Für alle löschen» geht nur für eigene Nachrichten. Die anderen Geräte prüfen, dass die Löschung von der Identität kommt, die die Nachricht geschickt hat. Eine Nachricht wird an Absender und ID zusammen erkannt, auch ihr gespeicherter Anhang, Reaktionen und Zitate (Reaktionen und Zitate älterer App-Versionen nennen den Absender nicht und gelten dann der ersten Nachricht mit dieser ID). Schickt jemand eine eigene Nachricht mit einer fremden ID, verdrängt oder löscht das nichts. Anhänge, die vor dem 16.12.2026 gespeichert wurden, liegen noch nur unter der ID. Wer die Nachricht schon gesehen oder fotografiert hat, behält sie natürlich im Kopf oder im Bild.
- Reaktionen: sechs feste Emoji, je Person eine.

## Sprachnachrichten und Einmal-Fotos

- Sprachnachricht: Mikrofon antippen, sprechen, senden (höchstens 5 Minuten, 32 kbit/s). Läuft als Datei über die Ratchet wie Bilder. Angezeigt wird nur, was am Dateikopf als MP4/AAC, WebM oder Ogg erkannt wird (CSP `media-src blob:`).
- Einmal-Foto («+» › «Photo, view once»): Der Empfänger öffnet es einmal im Vollbild, beim Schliessen wird es aus dem Speicher gelöscht. Der Absender sieht es selbst auch nicht. Schützt nicht vor Bildschirmfotos oder einer zweiten Kamera.

## Neuer Chat per Code

Oben in der Chat-Liste stehen drei Knöpfe: **Show my code** (QR-Symbol) legt einen Chat an und zeigt sofort den Einmal-QR-Code (ein Beitritt, 10 Minuten gültig). **Scan a code** (Sucher-Symbol) liest den Code der anderen Person; in der iOS-App mit der Kamera von iOS (`CipherScan` in `native/ios/App/App/CapacitorView.swift`, nur QR, das Bild bleibt im Gerät), im Browser mit `BarcodeDetector`, wo vorhanden. **+** legt eine Gruppe mit Namen und optionalem Raumpasswort an; für jedes Mitglied einen neuen Code zeigen.

Bei den ersten beiden heisst der Chat zuerst «New contact» und übernimmt den Namen des Gegenübers, sobald es beigetreten ist. Einen festen persönlichen Code gibt es bewusst nicht: Jeder Code gilt einmal und für einen Kontakt, damit niemand über mehrere Kontakte hinweg wiedererkennbar wird.

## Sperren

Automatisch (5 Minuten im Hintergrund, App geschlossen): entsperren mit Face ID oder Passphrase. Von Hand gesperrt (Schloss oben in der Chat-Liste): nur noch mit der Passphrase, auch nach dem Schliessen der App, bis sie einmal eingegeben wurde. So öffnet niemand CIPHER mit dem Gesicht der Besitzerin oder des Besitzers, nachdem sie es bewusst gesperrt haben. Der Panik-Knopf sperrt genauso. Grenze: Dieser Merker liegt im Browser-Speicher; wer auf einem Rechner die Entwicklerwerkzeuge bedient, kann ihn entfernen und dann Face ID anbieten lassen.

## Verlauf auf dem Gerät

Gespeicherte Chats behalten ihre Nachrichten, verschlüsselt im Tresor (AES-256-GCM mit dem Tresor-Schlüssel), nur auf diesem Gerät. Pro Chat einstellbar: für immer, 1 Monat, 1 Woche, 1 Tag oder gar nicht. Die Frist gilt für alle Chats: beim Entsperren und danach alle 6 Stunden, auch für Chats, die nicht geöffnet werden. Gespeichert werden Texte, Bilder, Dateien und Sprachnachrichten mit Reaktionen; «Löschen für alle» und «für mich» gelten auch im Verlauf. Selbstzerstörende Nachrichten und «einmal ansehen» werden nie gespeichert. In gespeicherten Chats steht die Selbstzerstörung darum standardmässig auf «Off», die Wahl gilt pro Chat. Das Notfall-Passwort löscht den ganzen Tresor samt Verlauf; der Panik-Knopf sperrt nur (der Verlauf bleibt verschlüsselt). Der Verlauf wird nicht zwischen eigenen Geräten abgeglichen: jedes Gerät hat den Verlauf ab seiner Verknüpfung. In der iOS-App ist der Tresor von iCloud- und Computer-Backups ausgenommen: Wer per Backup oder Schnellstart auf ein neues iPhone wechselt, verknüpft es mit «Link a new device», sonst sind die Chats dort nicht da. Von gelöschten Nachrichten bleibt nach Ablauf der Frist bis zu 32 Tage ein verschlüsselter Vermerk (Absender und Nachrichten-ID, kein Inhalt), damit eine verspätete Zustellung aus dem Postfach sie nicht zurückbringt. Bei «gar nicht» gibt es keine Vermerke: Eine Löschung wirkt dann nur, solange der Chat offen ist; nach einem Neustart kann eine verspätet zugestellte Nachricht wieder erscheinen. Grenze: Gelöschte und abgelaufene Einträge können auf dem Datenträger noch eine Weile in freien Bereichen der Browser-Datenbank liegen, verschlüsselt mit dem Tresorschlüssel. Wer Gerät und Passphrase hat, könnte sie mit forensischen Mitteln unter Umständen wiederherstellen.

«Notes to self» ist ein Chat nur mit sich selbst, ohne Server-Verbindung, nur auf diesem Gerät.

## Klingeln bei Anrufen

Ein eingehender Anruf klingelt, solange CIPHER offen ist: in der iOS-App nativ (`CipherRing`: Zweiklang, hält sich an den Lautlos-Schalter, Vibration alle 1,5 s, Stopp spätestens nach 60 s), im Browser als Zweiklang über Web Audio.

Ist die iOS-App geschlossen oder das iPhone gesperrt, weckt ein **VoIP-Push** über Apple (PushKit) die App, und iOS zeigt die normale Anrufanzeige (CallKit), auch im Sperrbildschirm. Dafür gibt es den Schalter **Settings › Calls › Wake for calls**. Er ist standardmässig ein; die App weist einmal darauf hin. Wer ihn ausschaltet (oder in einer früheren Version ausdrücklich abgelehnt hat), gibt die VoIP-Kennung keinem Chat zum Wecken; Anrufe erreichen das Gerät dann nur, solange Tikho offen ist. Ausschalten entfernt die Kennung beim Server aus allen Chats auf einmal: Chats geben dafür die alte Kennung mit, bis der Server das Entfernen bestätigt hat, danach keiner mehr. Meldungen für neue Nachrichten sind davon unabhängig:

- Der Anrufer legt für jedes abwesende Gerät einen verschlüsselten Klingel-Hinweis ins Postfach und markiert den Umschlag als Anruf. Der Server sieht also, **dass** ein Anruf an ein Postfach geht, in welchem Chat und über welche Verbindung (siehe «Was der Server sieht»), aber keinen Inhalt.
- Der Push an Apple enthält keinen Inhalt, nur eine zufällige Kennung dieses einen Anrufs (`{"aps":{},"c":1,"w":"…"}`, je Anruf neu vom Anrufer erzeugt). Dieselbe Kennung steht im verschlüsselten Klingeln; nimmt man in der Anrufanzeige an, übernimmt nur der Chat mit genau dieser Kennung den Anruf. Fehlt die Kennung, übernimmt kein Chat (er klingelt dann selbst). Alle abwesenden Empfänger eines Anrufs bekommen dieselbe Kennung. Die Anrufanzeige zeigt nur «Tikho», keinen Namen. Anrufe erscheinen nicht in der Anrufliste des iPhones.
- Annehmen, CIPHER öffnen, entsperren: der Chat verbindet sich, der Anrufer klingelt direkt durch, und der Anruf wird automatisch angenommen. Der Anrufer klingelt in diesem Fall 60 statt 45 s.
- Legt der Anrufer auf, bevor jemand annimmt, schickt der Server einen zweiten, ebenfalls leeren VoIP-Push mit derselben Kennung (`{"aps":{},"x":1,"w":"…"}`), und die Anzeige genau dieses Anrufs verschwindet; einen anderen Anruf beendet er nicht. Diesen Abbruch kann nur auslösen, wer die Kennung des Anrufs kennt: der Anrufer und in einer Gruppe die Mitglieder, die gerade verbunden sind und mitklingeln. Ältere App-Versionen ohne Kennung können ihren Weckruf nicht mehr abbrechen. Kommt er nicht an, endet die Anzeige nach 60 s von selbst; wurde schon angenommen und übernimmt kein Chat, nach 45 s.
- Der Server braucht dafür einen APNs-Schlüssel (`APNS_KEY_FILE`, `APNS_KEY_ID`, `APNS_TEAM_ID`); ohne ist die Funktion aus. Höchstens ein Weckruf je Gerät und Chat alle 15 s und 4 je Gerät und Minute; der erste aus einem Chat, der in dieser Minute noch keinen hatte, geht bis 12 trotzdem durch, damit ein einzelner Kontakt die Anrufe aus anderen Chats nicht verdrängt.

## Face ID in der iOS-App

Im Browser nutzt CIPHER einen Passkey mit PRF-Erweiterung. In der nativen App geht das nicht (Herkunft `capacitor://`), dort übernimmt der iOS-Schlüsselbund:

- Beim Einschalten verlangt die App einmal Face ID und legt dann ein zufälliges 32-Byte-Geheimnis im Schlüsselbund ab: `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` mit `.biometryCurrentSet`. Es verlässt das Gerät nie (kein Backup, kein iCloud) und wird ungültig, sobald ein Gesicht oder Finger neu registriert wird.
- Daraus leitet die App per HKDF einen Schlüssel ab, der den Tresorschlüssel verpackt (`meta.nb`). Die Passphrase funktioniert weiter; die Notfall-Passphrase gilt nur beim Tippen.
- Beim Entsperren verlangt die App zuerst ausdrücklich Face ID und liest den Eintrag dann mit genau dieser geprüften Sitzung. Im Simulator gab der Schlüsselbund den Eintrag ohne diese erste Sperre heraus; auf echten Geräten erzwingt die Secure Enclave die Zugriffsregel zusätzlich.
- Ausschalten, «Gerät löschen» und die Notfall-Passphrase entfernen den Eintrag aus dem Schlüsselbund.
- Code: `native/ios/App/App/CapacitorView.swift` (Erweiterung `CipherBio`), Anbindung in `public/home.js`.

## Notfall-Passphrase

Einstellungen › Emergency passphrase. Wird sie beim Entsperren eingegeben, löscht CIPHER sofort den ganzen Tresor und startet mit der Einführung wie neu. Ein- und Ausschalten verlangen die Passphrase. Gespeichert ist nur ein PBKDF2-Abdruck mit eigenem Salz (600 000 Runden). Das Löschen gilt erst als fertig, wenn die Datenbank bestätigt entfernt ist; bis dahin zeigt die App nur «Clearing this device» und lässt weder Entsperren noch Einrichten, Einladungen oder Geräteverknüpfung zu. Schlägt nur das Entfernen aus dem iOS-Schlüsselbund dreimal fehl, gilt das Löschen trotzdem als fertig: Der verbleibende Eintrag öffnet ohne Tresor nichts. Sie wirkt auch im Feld, in dem die App vor heiklen Schritten die Passphrase erneut verlangt. Ist eine Notfall-Passphrase eingerichtet, laufen beide Ableitungen bei jedem Entsperren gleichzeitig; ohne sie läuft nur eine, die Dauer kann also verraten, ob eine eingerichtet ist. Grenzen: Wer die Gerätedaten genau untersucht, sieht, dass eine Notfall-Passphrase eingerichtet ist. Nach dem Löschen bleiben ein im Browser eingerichteter Passkey (im Gerät bzw. Schlüsselbund) und ein Eintrag im Passwortmanager bestehen; die Push- und Weckadressen beim Server verfallen erst mit der Zeit (höchstens 30 Tage). Freie Bereiche der Browser-Datenbank können Reste enthalten (siehe «Verlauf auf dem Gerät»).

## Anrufe (Sprache, Video, Gruppe bis 4)

- WebRTC mit DTLS-SRTP. Angebot, Antwort und ICE-Kandidaten (samt DTLS-Fingerabdruck) laufen nur über die Ende-zu-Ende-verschlüsselte Ratchet: Der Server kann sich nicht in die Medien einklinken.
- Verbindung nur über das TURN-Relay von Cloudflare (`iceTransportPolicy: relay`, seit 15.12.2026): Teilnehmer sehen gegenseitig keine IP-Adressen, und die Server-IP taucht in keinem Anruf auf. Der Server holt bei `rtc.live.cloudflare.com` Zugangsdaten, die 1 h gelten, für jede Anfrage eigens (niemand bekommt die Zugangsdaten eines anderen) und gibt sie nur in bewährten Räumen (siehe Server-Speicher) oder wenn gerade zwei verschiedene Zugänge im Raum verbunden sind (das gilt auch für den Rückfall über `TURN_SECRET`). Wer zwei Verbindungen aufbaut, bekommt sie also. Obergrenzen je Stunde: 60 Anfragen je Netz (IPv4-Adresse oder IPv6-/48; `TURN_NET_HOUR`), 30 je Raum (`TURN_ROOM_HOUR`), insgesamt getrennt nach Topf: 20 000 für bewährte Räume (`TURN_PROVEN_HOUR`), 3000 für unbewährte (`TURN_FRESH_HOUR`), 1000 für unbewährte über Tor (`TURN_ONION_HOUR`); höchstens 20 gleichzeitig. Wer viele unbewährte Räume anlegt und das Kontingent leert, trifft damit keine bewährten Chats; reine Tor-Chats (nie bewährt) teilen sich ihren Topf und können von einem Tor-Nutzer für eine Stunde ausgeschöpft werden. Darüber gibt es kein Relay, der Anruf kommt nicht zustande (direkte Verbindungen gibt es nie). Was über eine einzelne Zugangsberechtigung läuft, begrenzt nur das Ausgabenlimit bei Cloudflare (`CF_TURN_KEY_ID`, `CF_TURN_TOKEN` in `/etc/cipher/turn.env`). Zugelassen sind nur Adressen von `turn.cloudflare.com`, auch `turns:` über Port 443.
- Gruppen: jede Person mit jeder (Mesh), höchstens 4. Das Relay sieht nur verschlüsselte Medien und Zeitpunkte.
- Das frühere eigene Relay (coturn) ist abgeschaltet, die Ports 3478 und 49160–49359 sind zu. Ohne Cloudflare-Schlüssel nutzt der Server wieder `TURN_SECRET`/`TURN_URLS`.
- Cloudflare sieht während eines Anrufs die IP-Adressen der Teilnehmer, Zeiten und Datenmenge, nicht den Inhalt.

## Kryptografie (Protokoll v5)

| Baustein | Verfahren |
|---|---|
| Raumgeheimnis | 256 Bit Zufall im `#Fragment` des QR-Links, optional + Passwort (PBKDF2-SHA-256, 600 000 Runden) |
| Ableitungen | HKDF-SHA-256 mit getrennten Labels: Beitritts-Token, Raum-ID, HMAC-Schlüssel, Paar-Salz |
| Schlüsselaustausch | hybrid: X25519 **und** ML-KEM-1024 (FIPS 203, Stufe 5, Post-Quanten) |
| Nachrichten | Double Ratchet mit X25519 + ML-KEM-1024, AES-256-GCM |
| Prüfung | HMAC-SHA-256 auf jedem Beitritt, Header als AAD in jeder Nachricht |

**Ablauf**

1. **Beitritt.** Der Server bekommt nur ein Beitritts-Token, das aus dem Raumgeheimnis abgeleitet ist, und speichert davon nur einen Hash. Wer bloss die Raum-ID kennt, kommt nicht hinein.
2. **Identität pro Tab.** Jeder Tab erzeugt beim Start eine Identität aus X25519 **und** ML-KEM-1024. Der Sicherheitscode deckt beide ab. Sie bleibt bis zum Schliessen gleich, damit sich die Sicherheitscodes bei einem Verbindungsabbruch nicht ändern und niemand sich an Warnungen gewöhnt. Die Sitzungsschlüssel sind bei jeder Verbindung neu.
   - **Neuverbindung eines geprüften Teilnehmers:** Der ✓ wird entfernt und das Senden an diese Person angehalten, bis man sie kurz gefragt und in der Liste bestätigt hat.
   - **Gleiche Identität zweimal gleichzeitig** (Tab kopiert oder gestohlen): laute Warnung, ✓ weg, an beide Verbindungen wird nichts mehr gesendet, beide werden benachrichtigt; von dort werden auch keine Admin-Befehle mehr angenommen.
   - **Vorgetäuschtes Verlassen:** Die alte Sitzung wird 5 Minuten aufbewahrt. Kommt über sie doch noch eine echte Nachricht, warnt die App und sperrt die Identität.
3. **Handshake pro Paar.** Beide Seiten senden neue Ephemeral-Schlüssel (bei gleichzeitigem Beitritt denselben kurzlebigen Broadcast-Schlüssel, der nach 60 s ersetzt und gelöscht wird) (X25519 + ML-KEM-1024) und einen Zufalls-Nonce. Jeder Handshake ist per HMAC an Raum, Absender-Verbindung, Empfänger-Identität und Empfänger-Nonce gebunden (ausser den Broadcast-Hellos beim gleichzeitigen Beitritt, die keinen Empfänger tragen; dort sichert erst die Schlüsselbestätigung). Wiedereinspielen, Umleiten oder Klonen durch den Server schlägt fehl. Die kleinere Identität kapselt ein ML-KEM-Geheimnis an den Ephemeral-Schlüssel des anderen, und jede Seite kapselt an den ML-KEM-Identitätsschlüssel der anderen (gegenseitige Post-Quanten-Authentisierung). Der Paarschlüssel entsteht aus `DH(eph, eph) ‖ DH(id, id) ‖ 3 × ML-KEM` über das ganze Transkript. Knacken müsste man X25519 **und** ML-KEM-1024. Wer heute aufzeichnet, um später mit einem Quantencomputer zu entschlüsseln, scheitert an ML-KEM.
4. **Schlüsselbestätigung.** Ein Teilnehmer erscheint erst, wenn eine Nachricht von ihm echt entschlüsselt wurde. Halbe oder umgeleitete Handshakes bleiben unsichtbar.
5. **Double Ratchet.**
   - **Neuer Schlüssel für jede Nachricht.** Der alte Kettenschlüssel wird sofort verworfen (Forward Secrecy). In der Live-Verbindung lässt sich eine verbrauchte Nachricht nicht noch einmal einspielen; zum Postfach siehe «Offline-Zustellung».
   - **Selbstheilen.** Bei jedem Richtungswechsel erzeugt der Antwortende neue X25519- und ML-KEM-Schlüssel und mischt ein frisches Geheimnis in den Wurzelschlüssel. Wer einen Schlüssel gestohlen hat, verliert den Zugang mit der nächsten Antwort.
   - **Erst prüfen, dann übernehmen.** Der Zustand ändert sich erst, wenn eine Nachricht nachweislich echt ist und der eigene Folgeschritt gelungen ist. Gefälschte Nachrichten können nichts verstellen.
   - **Lücken werden gemeldet.** Hält jemand Nachrichten in der Live-Verbindung zurück, zeigt die App «N Nachricht(en) fehlen» (im Postfach erkennt sie Wiederholungen, aber kein Weglassen). Verspätete Nachrichten werden noch zugestellt und als verspätet markiert.
   - **Fälschungen bremsen nicht.** Jeder Teilnehmer hat seine eigene Warteschlange. Nach 10 Fälschungen am Stück prüft die App 30 Sekunden lang nur noch billig. Sehr viele Fälschungen können eine Sitzung aber bis zur Neuverbindung stören.
6. **Feste Grössen.** Alle Header sind gleich gross (3176 Bytes), Inhalte sind auf 1-KB-Blöcke mit Zufall aufgefüllt.
7. **Namen.** Ein Name gilt ab der ersten Nachricht fest. Steuer- und Richtungszeichen werden entfernt. Doppelte und ähnlich aussehende Namen (kyrillisch, griechisch, Cherokee, Akzente, 0/O, rn/m) und Namen mit gemischten Schriften bekommen die ersten 5 Ziffern des Code-Kennzeichens angehängt (verglichen wird mit den gerade verbundenen Teilnehmern).

## Server

- Leitet nur streng geprüfte Felder weiter (feste Längen, nur Base64url). Nichts vom Client wird ungeprüft neu verpackt.
- Speichert keine lesbaren Inhalte und protokolliert keine Verbindungen. Auf der Platte liegen nur (jeweils mit Zeitstempeln, etwa wann ein Umschlag abgelegt oder ein Zugang zuerst gesehen wurde): verschlüsselte Offline-Umschläge gespeicherter Chats (höchstens 30 Tage, Dateien 7; kürzere Fristen wählt die App des Absenders), Hashes der Zugänge, Push-Adressen dieser Chats (verfallen nach Ablauf), verschlüsselte Support-Anfragen, die E-Mail-Adressen der Website-Registrierung (`signups.jsonl`) sowie die Schlüssel für Web Push und Apple-Meldungen.
- **Neustart (Deploy):** Beim Beenden schreibt der Server offene Schnellräume und unbenutzte Einladungen kurz in `live.json` (nur Raum-Hashes, Hashes der Zugänge und Ablaufzeiten, Rechte 600). Der nächste Start liest die Datei sofort und löscht sie. Älter als 15 Minuten wird sie verworfen. So überleben laufende Gespräche und offene Einladungen ein Update.
- **Begrenzungen:**
  - 64 KB pro Nachricht und 15 Nachrichten pro Sekunde.
  - 16 Teilnehmer pro Raum, 1000 Verbindungen insgesamt, 20 pro IP-Adresse bzw. IPv6-/64-Netz, 150 pro IPv6-/48 (Mobilfunk: viele Kunden je /48), über Tor 300 gemeinsam. Grenze: Sieben IPv6-/48-Netze genügen, um alle 1000 Plätze zu belegen.
  - Wer nicht innerhalb von 5 s beitritt, wird getrennt.
  - Langsame Empfänger werden getrennt, wenn der Rückstau samt der nächsten Nachricht 1 MB übersteigt, damit der Speicher nicht wächst. Postfach-Pakete sind höchstens 128 KB gross. Node hat eine feste Heap-Grenze (1400 MB), der Dienst 2 GB.
- Im Betrieb nimmt der Server nur Anfragen an die eingetragenen Adressen an (`ALLOWED_ORIGINS`, schützt vor DNS-Rebinding).
- Im Browser:
  - Strikte Content Security Policy ohne Inline-Skripte und ohne fremde Quellen; einbetten darf die App nur sich selbst (für die Chat-Rahmen), keine fremde Seite.
  - Kein Referrer, kein Cache.
  - Nachrichten werden nur als Text dargestellt, nie als HTML.

## Offline-Zustellung (Protokoll v6)

In gespeicherten Chats erreicht eine Nachricht auch Kontakte, die gerade nicht online sind. Im Quick Room gibt es das nicht.

- **Postfach pro Gerät und Chat.** Jedes Gerät erzeugt ein Geheimnis; die Postfach-Adresse ist dessen SHA-256-Hash. Abholen kann nur, wer das Geheimnis kennt. Das Gerät schickt es beim Anmelden an den Server; der Server sieht also, über welche Verbindung (Zugang und IP-Adresse) ein Postfach angemeldet und abgeholt wird. Namen kennt er nicht.
- **Postfach-Schlüssel.** X25519 + ML-KEM-1024, alle 24 Stunden neu; ältere werden nach 31 Tagen gelöscht (im strengen Modus nach 72 Stunden). Das Gerät meldet den öffentlichen Teil seinen Kontakten über den bestehenden Ende-zu-Ende-Kanal, und zwar nur, wenn beide gleichzeitig verbunden sind. Grenze: Treffen sich zwei Kontakte länger nicht live, verschlüsselt der Absender an einen alten Schlüssel; ist dieser beim Empfänger gelöscht (31 Tage, streng 72 Stunden), sind die Offline-Nachrichten unlesbar, und die App meldet nur «could not be read».
- **Paargeheimnis.** Jede Seite schickt der anderen über diesen Kanal einen eigenen Zufallswert. Nur die beiden kennen beide Werte. Das bestätigt den Absender (post-quantum, weil der Kanal es ist) und schliesst andere Teilnehmer desselben Chats aus.
- **Verschlüsselung.** Schlüssel = HKDF(Paargeheimnis ‖ X25519(Einweg-Schlüssel, Postfach) ‖ ML-KEM-Kapsel), gebunden an Raum, Richtung und Schlüssel-ID; Inhalt AES-256-GCM, 1-KB-Stufen. Im Klartext steht kein Absender: Der Empfänger findet ihn durch Probieren der Paarschlüssel.
- **Server.** Hält nur Geheimtext, löscht ihn beim Abholen (nach Quittung) oder spätestens nach Ablauf: kleine Umschläge (Texte, Reaktionen, Anrufhinweise) 30 Tage, grosse (Dateien) 7 Tage, im strengen Modus eines Chats 24 Stunden. Der Absender wählt, der Server begrenzt nur auf 30 bzw. 7 Tage; die kürzeren Fristen hält die App des Absenders ein (eine veränderte App könnte länger wählen). Postfächer werden alle 30 s (bei sehr vielen bis alle 5 Minuten) in `boxes.json` gesichert, mit .bak, und überstehen Neustarts. Die Datei enthält den Geheimtext der Postfächer und die Push-Adressen der Geräte (siehe «Mitteilungen»). Grenzen: 1000 Nachrichten und 12 MB pro Postfach, 64 Postfächer und 40 MB pro Chat, 300 MB insgesamt und je Netz (IPv4-Adresse, IPv6-/48) 100 MB pro Stunde, über Tor gemeinsam 200 MB. Ist das Gesamte voll, verliert der Chat mit den meisten Bytes seine ältesten Umschläge, auch wenn er selbst ablegt. Grenze: Ein Angreifer mit vielen Netzen und Räumen kann das Postfach so weit füllen, dass auch kleine Chats ältere Umschläge verlieren. Ob ein Umschlag als Datei gilt, entscheidet auch die Grösse, nicht nur die Angabe des Absenders. Bei einem Neustart werden offene Postfächer mitgesichert, abgelaufene verworfen.
- **Umfang.** Text, Antworten, Reaktionen, Löschen, Fotos, Dateien, Sprachnachrichten, dazu Anrufhinweise, Admin-Änderungen, Umzüge und Entfernen. Gespräche selbst nicht.
- **Wiederholungen.** Jedes Gerät merkt sich im Tresor, welche Umschläge es schon verarbeitet hat (je Absender bis 2000, je Chat bis 6000, 31 Tage). Vermerkt wird erst nach der Verarbeitung, bei Löschungen erst nach bestätigter Speicherung. Spielt der Server einen Umschlag erneut ein, wird er verworfen; selbstzerstörende Nachrichten und Einmal-Fotos kommen so nicht zurück. Ist der Speicher eines Absenders voll, gilt alles, was dieser Absender älter schickt als sein ältester verdrängter Eintrag, als gesehen: Ein Kontakt kann so nur seine eigenen verspäteten Umschläge verlieren, nicht die anderer. Grenzen: Der Vermerk wird kurz verzögert gespeichert; endet die App genau dann, kann ein bösartiger Server einen Umschlag nach dem Neustart noch einmal einspielen. Weglassen oder Umordnen durch den Server erkennt die App im Postfach nicht.
- **Ehrlich:** Für Offline-Nachrichten gilt Forward Secrecy nur im Takt der Schlüsselwechsel (24 h), nicht pro Nachricht wie in der Ratchet. Wer den Geheimtext vom Server kopiert **und** später Tresor und Passphrase des Empfängers erbeutet, kann Offline-Nachrichten der letzten bis zu 31 Tage lesen (strenger Modus: 72 Stunden). Wer das nicht will, stellt den Chat auf «Strict». «Strict» gilt für das, was dieses Gerät sendet, und dafür, wie lange es seine Postfach-Schlüssel behält; was andere an das Gerät senden, kann bis zu 30 Tage beim Server liegen, lässt sich aber nach 72 Stunden nicht mehr öffnen und wird nach einem Tag nicht mehr angezeigt. Der Server sieht ausserdem, wann ein Postfach etwas bekommt und wann es abgeholt wird.

## Benachrichtigungen (Push ohne Inhalt)

Nur wenn man sie in den Einstellungen einschaltet. Auf dem iPhone nur als Web-App auf dem Home-Bildschirm (iOS 16.4+); in der iOS-App über APNs (Meldungen) und, solange «Wake for calls» ein ist (Standard), über VoIP-Push (Anrufe).

- Bekommt das Postfach eines Geräts etwas, während das Gerät nicht verbunden ist, schickt der Server einen **leeren** Push an Apple bzw. Google (VAPID-signiert, ohne Nutzdaten). Das Telefon zeigt nur «New message»: kein Text, kein Absender, kein Chat-Name.
- Höchstens eine Meldung pro Gerät alle 30 Sekunden; Weckrufe für Anrufe höchstens einer je Gerät und Chat alle 15 Sekunden und 4 je Gerät und Minute; der erste Weckruf aus einem Chat, der in dieser Minute noch keinen hatte, geht bis 12 durch. Der Server schickt nur an `*.push.apple.com` und `fcm.googleapis.com`; der systemd-Dienst lässt ausgehend nur Adressbereiche von Apple, Google und Cloudflare zu (die von Cloudflare und Google sind breit; die eigentliche Sperre ist die Hostnamen-Prüfung im Code).
- Die Push-Adresse liegt im verschlüsselten Tresor und beim Server im Arbeitsspeicher und in der Postfach-Sicherung (`boxes.json`, damit Anrufe und Meldungen einen Neustart überstehen), höchstens 30 Tage ohne Erneuerung. Dasselbe Gerät hat in jedem gespeicherten Chat dieselbe Adresse; der Server kann diese Chats deshalb einem Gerät zuordnen. Dasselbe gilt für die Melde- und Weckkennungen der iOS-App (APNs und VoIP): gleiche Kennung in allen Chats eines iPhones, beim Server ebenfalls in `boxes.json`. Bei einem Umzug der Gruppe, beim Entfernen und wenn man alle Kontakte eines Chats blockiert, meldet das Gerät seine Adressen dort ab, sofern es gerade verbunden ist; sonst bleiben sie bis zum Ablauf (höchstens 30 Tage). Beim Löschen eines Chats meldet das Gerät die Adressen ab und wartet bis 4 Sekunden auf die Bestätigung des Servers, sofern der Chat gerade verbunden ist. Ist er nicht verbunden, bleiben die Adressen bis zum Ablauf (höchstens 30 Tage); ein früherer Kontakt kann das Gerät so lange noch wecken.
- Der Service Worker (`public/app/sw.js`) zeigt nur die Benachrichtigung an. Er fängt keine Anfragen ab und speichert nichts.
- **Ehrlich:** Apple bzw. Google erfahren, wann eine Benachrichtigung ankommt. Der Server sieht, dass mehrere Postfächer dieselbe Push-Adresse haben, also dass diese Chats zum selben Gerät gehören. Wer das nicht will, lässt Benachrichtigungen aus.

## Was der Server sieht

| Sieht er | Sieht er nicht |
|---|---|
| Hash des Beitritts-Tokens, zufällige Verbindungs-IDs; bei gespeicherten Chats diese Hashes dauerhaft auf der Festplatte | Raumgeheimnis, Passwort, Schlüssel, Namen, Inhalte |
| IP-Adressen (protokolliert sie nicht; mit Tor gar nicht) | wer welchen Sicherheitscode hat |
| Zeitpunkte, Anzahl Teilnehmer, wer an wen sendet | genaue Nachrichtenlänge (nur 1-KB-Stufe) |
| Geheimtext für abwesende Geräte, höchstens 30 Tage (Dateien 7; streng 24 h, wenn die App des Absenders das einhält), wann ein Postfach etwas bekommt und abgeholt wird, über welche Verbindung (Zugang, IP-Adresse) abgelegt und abgeholt wird | Inhalt, Namen der Beteiligten |
| Öffentliche Identitätsschlüssel in den Begrüssungen | wem sie gehören (Namen) |
| Mit Benachrichtigungen oder der iOS-App: Push-, Melde- und Weckkennungen eines Geräts, also welche Chats zum selben Gerät gehören | was die Benachrichtigung betrifft (sie ist leer) |

## Grenzen (ehrlich)

«Nicht knackbar» kann keine Software versprechen. Die Kryptografie ist Stand der Technik und wurde intern angegriffen (siehe unten). Die verbleibenden Grenzen:

- **Der Server liefert den Code aus.** Ein bösartiger Betreiber könnte manipuliertes JavaScript ausliefern, das Schlüssel abgreift. Gegen diesen Angreifer hilft keine Verschlüsselung in einer Web-App. Abhilfe: selbst hosten, Prüfsummen vergleichen (unten), langfristig ein installierter Client mit signierten Versionen.
- **Ein kopierter Tab.** Wer eine vollständige Kopie eines offenen Tabs erbeutet, kann sich als diese Person ausgeben, bis der Tab geschlossen wird. Die App erkennt gleichzeitige Kopien und vorgetäuschtes Verlassen. Isoliert der Server die echte Person aber vollständig, bleibt nur die Nachfrage, zu der die App bei jeder Neuverbindung zwingt.
- **Einmal-Einladungen.** Jeder QR-Code enthält ein Ticket, das der Server genau einmal und höchstens 10 Minuten lang annimmt (ein erneutes Anmelden verlängert es nicht; nach Ablauf kann ein Mitglied dasselbe Ticket neu anmelden, wie jedes neue). Ticket und Frist setzt nur der Server durch. Danach kommt nur hinein, wer seinen eigenen Zugangsschlüssel (pro Tab) kennt. Wer einen QR-Code abfängt und **vor** der eingeladenen Person benutzt, kommt hinein; die eingeladene Person wird dann abgewiesen, und der Sicherheitscode zeigt den Fremden. Der Link enthält das dauerhafte Raumgeheimnis: Ein ehrlicher Server lässt mit einem alten Link niemanden mehr hinein, ein bösartiger Server zusammen mit einem alten Link schon. Ausnahme Support: Ein Teilnehmer kann für den Support bis zu zwei dauerhafte Zugänge anmelden, ohne Ticket. Leere Räume ohne Chat-Liste behält der Server 24 h nur im Arbeitsspeicher (über einen Neustart nur für 15 Minuten, siehe `live.json`); Räume aus einer Chat-Liste bleiben erhalten.
- **Gruppen.** In einer Gruppe kann ein Teilnehmer, der das Raumgeheimnis kennt, zusammen mit dem Server einzelne Paare täuschen. Das deckt nur der Vergleich der Sicherheitscodes auf: In grossen Gruppen sind das viele Vergleiche. Der Server kann verschiedenen Teilnehmern auch unterschiedliche Nachrichten-Verläufe zeigen; fehlende Nachrichten werden gemeldet, ein vollständiger Abgleich aller Verläufe fehlt. Auch ein Mitglied kann verschiedenen Empfängern verschiedene Inhalte schicken. Die Admin-Liste übernimmt ein neues Mitglied von den anderen: Es gilt, was die meisten Personen melden, bei Gleichstand niemand. Solange das nicht entschieden ist (zwei Personen melden dasselbe und niemand widerspricht, oder nach 24 Stunden die Mehrheit, auch gegen Gegenstimmen), nimmt das neue Mitglied kein Entfernen und keinen Umzug an; solche Befehle warten und gelten danach nur, wenn der Absender dann Admin ist. Grenzen: Gezählt werden Personen nach ihren verknüpften Geräten; wer sich mit eigenen Einladungen weitere Identitäten holt, zählt mehrfach. Ist nur ein bösartiges Mitglied mit dem neuen online, kann es sich nach 24 Stunden bei ihm als Admin durchsetzen; zwei eigene Identitäten genügen sofort. Bei Gleichstand endet die Abstimmung nie; ein einzelnes Mitglied kann so das Entfernen bei Neuen dauerhaft verhindern. Der Admin, der eine Gruppe umziehen lässt, erzeugt die neuen Zugänge aller Mitglieder und kennt sie.
- **Das Endgerät.**
  - Schadsoftware, Browser-Erweiterungen, Screenshots, Tastatur-Lernspeicher (Gboard, SwiftKey, iOS) und Scanner-Apps mit Verlauf umgehen jede Verschlüsselung.
  - Der Browser-Verlauf kann den Einladungslink noch enthalten. Die Panik-Taste kann ihn nicht löschen.
  - Am besten im privaten Fenster ohne Erweiterungen nutzen und mit der System-Kamera scannen.
- **Gestohlenes Gerät mit Chat-Liste.** Wer den Tresor kopiert, kann die Passphrase offline erraten. 600 000 PBKDF2-Runden bremsen, ersetzen aber keine lange Passphrase. Mit Gerät und Passphrase (oder entsperrtem Face ID) sind alle gespeicherten Chats offen. Mit eingeschaltetem Verlauf liegen die Nachrichten verschlüsselt im Tresor und sind damit ebenfalls offen. Mit den Postfach-Schlüsseln liessen sich zudem Offline-Nachrichten der letzten bis zu 31 Tage (streng: 72 Stunden) lesen, falls jemand deren Geheimtext vom Server hat. Wer ein entsperrtes Gerät kurz in der Hand hat, sieht, was offen ist, kann aber ohne Passphrase weder ein neues Gerät verknüpfen noch Face ID einschalten noch die Notfall-Passphrase ein- oder ausschalten. Das Bestätigungsfeld bittet Passwortmanager, nicht auszufüllen; Safari und der iCloud-Schlüsselbund halten sich nicht verlässlich daran. Nach 5 Fehlversuchen in dieser Abfrage sperrt die App hart; der Zähler gilt aber nur bis zum Neuladen, und am Sperrbildschirm selbst ist die Zahl der Versuche nicht begrenzt (nur verlangsamt).
- **Speicher.** ML-KEM-Schlüssel und Teile der Ketten liegen als Bytes im JavaScript-Speicher, weil Browser ML-KEM noch nicht nativ anbieten. Wo möglich, werden sie überschrieben. Web-Crypto-Schlüssel und Texte im Speicher lassen sich von einer Webseite nicht sicher löschen.
- **Sicherheitscode und Quantencomputer.** Der Code deckt seit v5 auch die ML-KEM-Identitäten ab. Wer sich dazwischenschalten will, muss X25519 **und** ML-KEM-1024 brechen.
- **Metadaten.** Wer wann wie viel an wen sendet, sieht der Server. Der Header zeigt Nachrichtennummern und Ratchet-Wechsel. Für Anonymität gegenüber dem Server: Tor Browser und Onion-Dienst.
- **Prüfungen.** Die Prüfungen unten hat die SierraSix AG gemacht.

## Sicherheitsprüfung (Dezember 2026)

Zwei getrennte Prüfungen haben den Code ohne Vorwissen angegriffen, eine die Kryptografie, eine Server und Web. Die Krypto-Prüfung hat danach vier weitere Runden mit eigenen Angriffsskripten gefahren, bis die damals gefundenen Angriffe abgewehrt oder erkannt wurden. Gefunden und behoben:

| Schwere | Fund | Status |
|---|---|---|
| kritisch | Server liess sich mit einer präparierten Nachricht abstürzen | behoben (Schema-Prüfung) |
| hoch | Server konnte Handshake wiedereinspielen und Sitzung klonen | behoben (v4: Bindung an Empfänger, Nonce, Absender) |
| hoch | Gestohlene Sitzungsschlüssel heilten nie | behoben (v4: neue Schlüssel pro Verbindung und Handshake) |
| hoch | Speicher-Erschöpfung über langsame Empfänger | behoben (Rückstau-Grenze) |
| hoch | Unbegrenzte Verbindungen | behoben (Limits, Beitritts-Timeout) |
| mittel | Raum sperren mit bekannter Raum-ID | behoben (Beitritts-Token) |
| mittel | Zurückgehaltene Nachrichten blieben unbemerkt | behoben (Lücken-Meldung) |
| mittel | Namens-Täuschung, Bidi-Zeichen | behoben (feste Namen, Code-Kennzeichen) |
| mittel | Geheimnis blieb in Adresszeile bis Skripte geladen waren | behoben (frag.js zuerst) |
| mittel | App-Umschalter zeigte Chat | behoben (Verhüllen im Hintergrund) |
| mittel | Herkunftsprüfung hinter Proxy, DNS-Rebinding, CSP für Onion | behoben (ALLOWED_ORIGINS) |
| mittel | Gleichzeitiger Beitritt: zwei Personen verbanden sich nie | behoben (gemeinsamer Broadcast-Schlüssel) |
| mittel | 5-stelliges Kennzeichen in Sekunden erzwingbar | behoben (10 Ziffern, ✓ für geprüfte) |
| mittel | Codes änderten sich bei jeder Neuverbindung | behoben (Identität pro Tab) |
| hoch | Kopierter Tab wurde still als «neu verbunden» übernommen | behoben (Kopie-Erkennung, Senden angehalten) |
| mittel | Vorgetäuschtes Verlassen | erkannt, sobald eine echte Nachricht durchkommt |
| niedrig | Ausbremsen mit gefälschten Nachrichten | behoben (eigene Warteschlange, Sparmodus) |
| niedrig | Ähnliche Namen (Ꭺlice, Alіce) | behoben |
| niedrig | Passwortmanager speicherte Raum-Passwort | behoben |
| hoch | ML-KEM nicht im Sicherheitscode, keine Einmal-Einladungen | behoben (v5) |
| offen | Code-Auslieferung durch den Server, vollständig isolierte Person bei kopiertem Tab, Gruppen-Abgleich | siehe Grenzen |

## Interne Prüfung (SierraSix AG, 16. Dezember 2026)

Geprüft von der SierraSix AG. Vier Bereiche: Live-Protokoll v5, Offline-Zustellung, Verknüpfen, Gruppen und Support, Tresor, Rahmen und Browser, Server und Konfiguration. Am selben Tag drei weitere Runden mit jeweils neuen Prüfern, die vor allem die Korrekturen der vorigen Runde angriffen, und danach ein ausführlicher Gesamt-Audit mit fünf Prüfern über das ganze System. In jeder Runde hielten Korrekturen nicht oder brachten neue Fehler (Runde 4 fand zwei davon live; beide wurden noch am selben Tag behoben); die Tabelle zeigt den Stand danach. Die Funde wurden vor dem Beheben am Code nachvollzogen, die Korrekturen mit lokalen Tests und einem lokalen Lasttest geprüft. Am kryptografischen Kern (Handshake, Ratchet, Umschläge, Sicherheitscode) fanden wir keinen Weg, Nachrichten mitzulesen.

| Schwere | Fund | Status |
|---|---|---|
| hoch | Postfach-Gesamtgrenze füllbar, danach keine Offline-Zustellung; mit vielen Räumen auch fremde Postfächer leerbar | gemildert (Verdrängung beim grössten Raum, auch beim ablegenden; Bytes je Netz und Stunde begrenzt, gezählt erst nach gelungener Ablage; mit vielen Netzen weiter möglich) |
| hoch | Korrektur der zweiten Runde: bei voller Gesamtgrenze ging ein abgelegter Umschlag still verloren, der Speicher blieb als belegt gezählt | behoben (dritte Runde) |
| hoch | Raumtabelle für 180 Tage füllbar, «bewährt» mit zwei eigenen Verbindungen billig zu erreichen | gemildert (bewährt nur aus zwei Netzen oder nach 20 Stunden, auch über Neustarts; bewährte Räume weichen erst nach 60 Tagen ohne Nutzung; Raten je Tag, auch für Tor; eine Person mit IPv4 und IPv6 gilt weiter als zwei Netze) |
| hoch | Viele Räume mit je 64 Zugängen konnten den Arbeitsspeicher sprengen, die Raum-Datei wurde als ein String geschrieben | gemildert (Obergrenze 1,5 Millionen Zugänge, Raum-Datei zeilenweise) |
| kritisch | Die Obergrenze der Zugänge liess sich mit rund 23 000 Räumen füllen, danach keine neuen Chats | gemildert (Zugänge eines Umzugs kosten Raum-Kontingent, ganz oder gar nicht; bei voller Grenze weicht der unbewährte Raum mit den meisten Zugängen; mit vielen Netzen weiter möglich) |
| mittel | Notfall-Löschen: Ein fälliger Speichervorgang konnte die Tresor-Datenbank während des Löschens neu anlegen (verschlüsselte Reste, Löschung trotzdem als fertig gemeldet) | behoben (16.12.2026: Rahmen, Speicher-Timer und Tresorschlüssel werden zuerst beendet, danach öffnet nichts mehr die Datenbank) |
| hoch | Verknüpfen: Ein Server mit abgefangenem Link konnte den 6-stelligen Code erzwingen und alle Chats übernehmen | behoben (Code aus dem geheimen Material des Kanals) |
| mittel | Ein präparierter Umschlag blockierte das Postfach eines Opfers 30 Tage | behoben (ungültige Werte gelten als unlesbar und werden quittiert) |
| mittel | Ein zweiter Anruf verdrängte ein laufendes Gespräch, Kamera und Mikrofon liefen verdeckt weiter | behoben (der zweite Anrufer bekommt «besetzt»; wer in der iOS-Anrufanzeige annimmt, beendet das laufende Gespräch) |
| mittel | iOS: Tresor im iCloud- bzw. Computer-Backup; nach dem Notfall-Löschen weiter kurze Anrufanzeigen; eingebaute HTTP-Schnittstelle umging die CSP | behoben ab dieser Version (Web-Speicher vom Backup ausgenommen, ältere Backups enthalten den Tresor weiter; Weckrufe nach dem Löschen abgemeldet; HTTP- und Cookie-Schnittstelle abgeschaltet) |
| hoch | Verbindungsgrenze mit einem IPv6-Netz erschöpfbar | gemildert (je /64 und 150 je /48; sieben /48 genügen weiter) |
| mittel | Korrekturen der zweiten Runde trafen echte Nutzer: Mobilfunk-/48, CGNAT, Dateiversand an mehrere Abwesende, Selbstaussperrung bei voller Tabelle, Tor-Kontingent | gemildert (Grenzen angehoben, Ablehnungen bei voller Tabelle zählen nicht, Wiederholung mit wachsendem Abstand; Tor-Nutzer teilen sich weiterhin ein Kontingent) |
| hoch | Speicher: Rückstau und grosses Postfach konnten den Dienst beenden | gemildert (Rückstau 1 MB je Verbindung, Pakete 128 KB, feste Heap-Grenze, Gesamtgrenze auch beim Laden, Dateien zeilenweise mit Schlusszeile, .bak) |
| hoch | Entsperrtes Gerät ohne Passphrase auf ein fremdes Gerät klonbar | behoben (Passphrase vor dem Verknüpfen, kein Tresorschlüssel mehr übertragen) |
| hoch | Mitglied konnte sich bei neuen Mitgliedern als Admin ausgeben und sie sofort entfernen oder umziehen lassen | gemildert (Mehrheit der Personen; bis zur Entscheidung werden Entfernen und Umzug vorgemerkt und gespeichert; nach 24 h entscheidet die Mehrheit auch gegen Gegenstimmen; Stimmen blockierter Identitäten zählen nicht; zwei übereinstimmende Personen ohne Widerspruch entscheiden sofort, eigene Zweitidentitäten zählen weiter mehrfach; Gleichstand endet nie) |
| hoch | Korrekturen der zweiten Runde: Admin-Befehle nach einer Neuverbindung still verworfen, Abstimmung durch eine Gegenstimme dauerhaft offen, vorgemerkter Umzug ging beim Neuladen verloren | behoben (dritte Runde) |
| hoch | Fremde Nachrichten-ID überschrieb oder löschte den gespeicherten Anhang eines anderen | behoben (Anhang je Absender und ID, neue Einträge) |
| hoch | Server konnte Offline-Umschläge erneut einspielen (Einmal-Fotos, selbstzerstörende Nachrichten kamen zurück) | behoben (verarbeitete Umschläge im Tresor gemerkt; Rest siehe «Wiederholungen») |
| mittel | Kontakt konnte über den Wiederholungsschutz Offline-Nachrichten anderer still verwerfen lassen, auch blockiert | behoben (Speicher und Untergrenze je Absender, Blockierte werden nicht vermerkt) |
| mittel | Löschung ging verloren, wenn das Speichern beim ersten Mal scheiterte | behoben (Vermerk erst nach der Verarbeitung) |
| mittel | Nach Löschen eines Chats oder Blockieren weiter Weckrufe möglich | gemildert (Löschen und Blockieren: Abmeldung nur, wenn der Chat verbunden ist, sonst bis 30 Tage; Weckrufe je Gerät und Chat begrenzt, der erste Weckruf je Chat und Minute geht bis 12 durch) |
| mittel | Wiederholungsschutz: alte Einträge ohne Absender öffneten beim Verdrängen eine Lücke, Untergrenze aus gekürztem Zeitstempel | behoben (dritte Runde) |
| mittel | Passphrase-Abfrage: unbegrenzte Versuche, Notfall-Passphrase wirkungslos, Notfall-Passphrase ohne Bestätigung setzbar | gemildert (eine Prüfung zugleich über alle Formulare; der Zähler gilt nur bis zum Neuladen, am Sperrbildschirm unbegrenzt) |
| mittel | Passphrase-Abfrage: Ausfüllen durch den Passwortmanager | gemildert (Hinweis an Passwortmanager; Safari und Schlüsselbund halten sich nicht verlässlich daran) |
| mittel | Korrektur der zweiten Runde: «Face ID einschalten» direkt nach dem Einrichten tat nichts; Reaktionen auf eigene Nachrichten von einem anderen eigenen Gerät kamen nicht an | behoben (dritte Runde) |
| mittel | Kontakt konnte fremde Anrufe in der Anrufanzeige abbrechen oder Weckrufe unterdrücken | behoben (Abbruch nur mit der Anruf-Kennung, die Anrufer und mitklingelnde Empfänger kennen, Abstand je Chat, gedrosselt wird nichts mehr als gesendet vermerkt) |
| mittel | Weckkennung ging bei ausgeschaltetem Wecken bei jeder Verbindung an den Server | behoben (bis der Server das Entfernen bestätigt) |
| mittel | Entfernte Mitglieder konnten nach einem Umzug weiter wecken | gemildert (Abmeldung im alten Raum, wenn verbunden) |
| mittel | Aufbewahrungsfrist nur für geöffnete Chats | behoben (alle Chats, alle 6 Stunden) |
| mittel | TURN-Zugang für jeden mit eigenem Raum, Anfragenflut an Cloudflare | gemildert (nur bewährte Räume oder zwei gleichzeitig verbundene Zugänge, auch im Rückfall; seit 16.12.2026 eigene Zugangsdaten je Anfrage, Obergrenzen je Netz, je Raum und getrennte Töpfe für bewährte, unbewährte und Tor-Räume; Verkehr je Zugangsberechtigung begrenzt nur das Ausgabenlimit) |
| mittel | Teure Suchen über alle Räume von aussen auslösbar; Postfach-Sicherung blockierte bei viel Inhalt | gemildert (vergebliche Suchen zählen stündlich, danach 10 s keine neue; Suche nur über Räume mit Postfach, Sicherungsabstand passt sich an) |
| mittel | Support-Eingang und Registrierung mit einem IPv6-Netz füllbar | gemildert (auch je /48, Obergrenze für die Registrierung) |
| mittel | Deploy über /tmp, Paket-Skripte als root | behoben (Zwischenablage im Home, ohne Paket-Skripte) |
| mittel | Panik sperrte nicht hart; Notfall-Löschen liess Einführungs-Merker, Badge, Service Worker zurück | behoben |
| niedrig | Empfänger dekodierte PNG und WebP ohne Klick | behoben (nur JPEG) |
| niedrig | Kleinere Punkte: Einladungen eines Mitglieds über Neuverbinden blockierbar, angenommener Anruf blieb hängen, Einladungslink störte laufendes Verknüpfen, Lösch-Vermerke unbegrenzt | behoben |
| mittel | Rund 70 Aussagen in diesem README beschrieben mehr Schutz als der Code (alle Runden) | grösstenteils berichtigt |
| offen | Wer viele Netze hat, kann Raumtabelle, Verbindungen und Postfach weiterhin füllen; ein Tor-Nutzer kann das gemeinsame Tor-Kontingent für einen Tag aufbrauchen; Raten-Zähler beginnen nach einem Neustart neu; die Registrierung lässt sich ohne Bestätigung der E-Mail-Adresse füllen; zwei kollaborierende Mitglieder entscheiden die Admin-Abstimmung bei Neuen sofort; Löschen auf dem Datenträger nicht forensisch sicher; Rahmen gleicher Herkunft ohne Sandbox; Einladung trägt dauerhaftes Raumgeheimnis; gestohlenes erstes Gerät kann andere Geräte sperren; Server sieht Postfach-Metadaten; Support-Anfragen zuordenbar; feste Geräte-ID an alle Kontakte; Postfach-Schlüssel nur live verteilt; Anhangs-Namen im Tresor verraten Absender forensisch; Relay-Zugangsdaten geteilt | siehe Grenzen und die jeweiligen Abschnitte |

## Dateien und Prüfsummen

```
server.js          Relay-Server (Node, ws)
public/index.html  Oberfläche
public/frag.js     entfernt das Geheimnis sofort aus der Adresszeile
public/app.js      Kryptografie und Protokoll
public/home.js     Chat-Liste, verschlüsselter Tresor, Passphrase und Face ID
public/app/sw.js   Service Worker nur für leere Benachrichtigungen (kein fetch-Handler)
public/style.css   SIERRASIX-Design
public/fonts/      Alexandria, Inter, IBM Plex Mono (lokal)
public/brand/      SIERRASIX-Zeichen
public/vendor/     qrcode.js: qrcode-generator 2.0.4 (MIT, Kazuhiko Arase)
                   mlkem.js:  ML-KEM-1024 aus @noble/post-quantum 0.8.0 (MIT, Paul Miller), esbuild
build/pq-entry.js  Quelle für mlkem.js; neu bauen: npm run build:vendor
native/            iOS-App (Capacitor): der Web-Code aus public/ fest eingebaut
```

SHA-256 der ausgelieferten Skripte, zum Vergleich mit dem, was der Browser bekommt:

```
a1d0146a09d35f85e19658a58381b9b000e55ccfe51da008ae5b76ab8a9323ef  public/app.js
f5cde35454f39afa59819a98145180cf353d5ef874c98e1578fdeb5e8510529e  public/frag.js
3be2276cadf611a7bce2a3350afad7d6085a090e668a5c582e28fa4a2e611181  public/home.js
1aef27b49e73f360a055d545455ca5d9c8cc4ae62d974372cd97e348c5d52832  public/vendor/mlkem.js
79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c  public/vendor/qrcode.js
67b66b8d74a211d039e36e4820c27ef610bff7912180666f14d3145e4c843cfb  public/index.html
2f1bc706d88c2e67724e1cbc43a7ea90eeb45397739d1daca555e9468b002483  public/style.css
e4df7ee2cb6b5e37b1f86038e4483e1981fc09be80ce26e55fa2a8fe3e4fde2a  public/app/sw.js
```

Prüfen: `curl -s https://app.tikho.app/app.js | shasum -a 256`

Website (Landingpage, Technik, Transparenz, Datenschutz, Impressum) liegt auf https://tikho.app (nicht in diesem Repository), der Messenger auf eigener Herkunft unter https://app.tikho.app/app/ (APP_HOST). Links auf tikho.app/app/ leiten samt Einladung dorthin um; die Website liefert keine App-Skripte aus und nimmt keine WebSockets an. Die alten Namen cipher.sierrasix.com und cipher-app.sierrasix.com sowie www.tikho.app leiten dauerhaft um (MOVED_HOSTS); Daten einer alten Browser-Installation bleiben an der alten Adresse und ziehen nicht mit. Universal Links: app.tikho.app liefert /.well-known/apple-app-site-association (IOS_APP_ID), die iOS-App öffnet Links unter /app/ selbst (CipherLink-Erweiterung). Der App-Store-Knopf der Website zeigt auf /ios, das auf IOS_URL aus /etc/cipher/site.env umleitet (TestFlight, später App Store).
