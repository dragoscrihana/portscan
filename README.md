# PortScope

Proiect de master „Port scanning using AI agents”: Dima Dan, Dima Vlad, Crihana Dragoș.

## Scop

PortScope este o aplicație locală care scanează porturile TCP ale unei ținte autorizate cu ajutorul unor agenți AI. Proiectul compară două metode de scanare (TCP connect și half-open SYN) și arată cum agenții AI pot orchestra scanarea și interpreta rezultatele fără să controleze ținta sau traficul. Acesta rămâne fixat de backend.

## Ce face aplicația

1. **Scanare**: alegi ținta, porturile și metoda: **TCP connect** (integrat) sau **half-open SYN** (prin nmap). Porturile sunt împărțite în loturi disjuncte, scanate în paralel de 1–8 agenți.
2. **Agenți AI** (opțional, Ollama + Qwen3 local, pe GPU): fiecare agent cere scanarea lotului său prin *tool calling*. Un validator din backend execută doar cererile corecte: unealta oferită, lotul alocat, o singură dată. Fără AI, aceleași loturi sunt scanate determinist.
3. **Banner grabbing**: pe porturile deschise se citește bannerul serviciului (produs și versiune, de ex. `OpenSSH 9.3p2`).
4. **Căutare CVE**: pentru fiecare produs și versiune se caută CVE-urile în **NVD**, cu scor **EPSS** și marcaj **CISA KEV**, prioritizate KEV → CVSS → EPSS. Spre internet pleacă doar identificatorul produsului, niciodată IP-ul țintei.
5. **Raport**: rezultatele apar live în pagină, cu jurnalul agenților, și se exportă ca **PDF** și **JSON**. Agenții AI adaugă interpretări și recomandări, marcate ca necesitând verificare.

Aplicația doar identifică și raportează: nu rulează exploit-uri și nu încearcă să evite detecția.

## Rulare

Din PowerShell, în folderul proiectului:

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

Scriptul cere confirmare UAC (rulare ca Administrator, necesară pentru SYN). Apoi verifică tot ce trebuie și afișează `[OK]` / `[ATENȚIE]` / `[EROARE]` cu soluția pentru fiecare problemă:

- Node.js 22+;
- Python + `reportlab`, pentru PDF;
- nmap + Npcap, pentru SYN;
- Ollama și modelul AI;
- accesul la NVD.

Dacă lipsește ceva opțional, aplicația pornește fără funcția respectivă. Scriptul oferă singur instalarea `reportlab` și descărcarea modelului AI.

Apoi deschide **http://127.0.0.1:8787**. Oprire: `Ctrl+C` în fereastra scriptului.

Opțiuni: `-Targets '127.0.0.1,192.168.1.20'` (ținte permise; implicit doar `127.0.0.1`), `-Model 'qwen3:4b'`, `-NoAI`.

## Laborator de test (Docker)

`lab/docker-compose.yml` pornește servicii reale, vulnerabile și corectate, accesibile **doar** pe `127.0.0.1`:

| Port | Serviciu | Versiune | Rezultat așteptat |
|---|---|---|---|
| 80 | Apache httpd | 2.4.49 | CVE-2021-41773 / CVE-2021-42013 (în KEV) |
| 8080 | Apache httpd | 2.4.62 | versiune corectată (martor) |
| 22 | OpenSSH | 9.3p2 | candidați NVD, inclusiv regreSSHion (CVE-2024-6387) |
| 6379 | Redis | 6.0.16, fără parolă | candidați Redis din NVD |
| 21 | vsftpd | actuală | martor corectat |

```powershell
docker compose -f lab/docker-compose.yml up -d --build   # pornire
docker compose -f lab/docker-compose.yml down            # oprire
```

Test rapid: pornește laboratorul și aplicația, scanează ținta `127.0.0.1` pe porturile `21,22,80,6379,8080`, o dată cu TCP connect și o dată cu SYN. Compară rezultatele, apoi descarcă raportul PDF.

Dacă pe Windows rulează deja un serviciu pe 80, 22 sau 21, schimbă portul din stânga în `docker-compose.yml` (de ex. `"127.0.0.1:2222:22"`).
