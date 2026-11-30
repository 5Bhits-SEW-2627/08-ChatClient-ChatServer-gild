# Socketserver mit TLS

Der Server verwendet `zertifikat.p12`, um seine Identität nachzuweisen und den TLS-Schlüssel bereitzustellen. Clients prüfen die Identität des Servers anhand des öffentlichen Zertifikats `zertifikat.crt`. Das Zertifikat und der private Schlüssel werden nicht an Clients übertragen.

Die Solution startet das Projekt `Server.cs`; dessen ausführbarer Code liegt in `Server.cs\Program.cs`. Die danebenliegende `Server1.cs` ist ein älterer, nicht in der Solution eingebundener Prototyp.

## Starten

1. Öffne ein Terminal im Ordner `Server.cs`.
2. Starte das Programm mit `dotnet run`.
3. Gib `s` ein und danach einen Servernamen.
4. Beim Pfad zum Zertifikat kannst du Enter drücken, wenn die Datei `zertifikat.p12` im Projektordner oder einem übergeordneten Ordner gefunden wird. Andernfalls gib den vollständigen Dateipfad ein.
5. Gib das Passwort der `.p12`-Datei ein. Die Eingabe wird nicht angezeigt.
6. Starte in einem zweiten Terminal nochmals `dotnet run`, gib `c` ein und trage die Server-IP ein. Auf demselben Computer ist das `127.0.0.1`.
7. Gib einen Benutzernamen ein. Bei der Abfrage nach `zertifikat.crt` kannst du ebenfalls Enter drücken, wenn die Datei gefunden wird.
8. Server und Client fragen nach dem Port. Drücke Enter, um den Standardport `5000` zu verwenden. Wenn er belegt ist, beendet der Server die andere Serverinstanz oder wähle einen freien Port. Gib bei allen Clients denselben Port ein, den der Server anzeigt.

Für Clients auf anderen Computern müssen beide Geräte erreichbar und der verwendete TCP-Port in der Firewall freigegeben sein. Die Clients benötigen nur die öffentliche `.crt`-Datei. Die `.p12`-Datei samt Passwort und privatem Schlüssel bleibt beim Server.

### TLS-Fehler „Received an unexpected EOF“

Dieser Fehler bedeutet, dass die Gegenstelle die Verbindung während des TLS-Handshakes geschlossen hat. Prüfe zuerst, ob das Serverfenster noch läuft und welchen Port es tatsächlich anzeigt. Gib exakt diesen Port beim Client ein. Beende alte Serverinstanzen mit `Strg+C`, damit der Client nicht versehentlich einen alten oder unverschlüsselten Server erreicht. Server und Client müssen aus derselben aktuellen Solution gestartet werden. Verwende außerdem das zum Serverzertifikat passende `zertifikat.crt`.

## Was passiert bei TLS?

Der Server lädt beim Start die `.p12`-Datei in den benutzerbezogenen Schlüsselcontainer. Beim TLS-Handshake weist er damit seine Identität nach; danach werden Nachrichten verschlüsselt übertragen. Der Client vergleicht den SHA-256-Fingerabdruck des Serverzertifikats mit `zertifikat.crt`. Bei einer Abweichung wird der Verbindungsaufbau abgelehnt. Die Nachrichten werden erst nach erfolgreichem TLS-Handshake an den Chatserver weitergegeben.

Der TLS-Schutz verschlüsselt die Verbindung und prüft das Serverzertifikat. Er ersetzt keine Benutzeranmeldung oder Berechtigungsprüfung für den Chat.
