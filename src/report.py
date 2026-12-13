import io, json, os, sys
from html import escape
from reportlab.platypus import SimpleDocTemplate, Paragraph, PageBreak, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

job = json.loads(sys.stdin.buffer.read())
font = os.path.join(os.environ.get('WINDIR', 'C:/Windows'), 'Fonts', 'arial.ttf')
styles = getSampleStyleSheet()
if os.path.exists(font):
    pdfmetrics.registerFont(TTFont('Report', font))
    for style in styles.byName.values(): style.fontName = 'Report'
styles['BodyText'].leading = 15
styles['BodyText'].spaceAfter = 8
buffer = io.BytesIO()
doc = SimpleDocTemplate(buffer, pagesize=(595.28,841.89), rightMargin=44,leftMargin=44,topMargin=48,bottomMargin=48,title='PortScope - Raport de scanare',author='PortScope')
story=[]
def p(text, style='BodyText'):
    story.append(Paragraph(escape(str(text)).replace('\n','<br/>'),styles[style]))
def section(title,text):
    p(title,'Heading2');p(text)
p('PORTSCOPE','Title')
p('Raport de scanare autorizată','Heading1')
p('Proiect de master · Securitatea informației & inteligență artificială')
p('Dima Dan · Dima Vlad · Crihana Dragoș')
section('Identificarea execuției',f"ID: {job['id']}\nȚintă: {job['target']}\nStare: {job['status']}\nÎnceput (UTC): {job['started']}\nSfârșit (UTC): {job.get('finished','-')}")
method = f"Conexiuni TCP connect active, în paralel; plafon global {job['concurrency']} conexiuni, timeout 1000 ms. Porturi selectate: {len(job['ports'])}. Vârf măsurat: {job.get('stats',{}).get('peak_connections','-')} conexiuni simultane." if job.get('concurrency') else 'Conexiuni TCP standard, secvențiale; timeout 1000 ms și pauză fixă 100 ms între conexiuni.'
retry = f" Reîncercare pe rezultate neconcludente: până la {job['retries']} probe suplimentare cu timeout extins; porturi reîncercate: {job.get('stats',{}).get('retried',0)}." if job.get('retries') else ''
nmap_flags = {'syn': '-sS (half-open)'}
if job.get('engine') in nmap_flags:
    method = f"Scanare prin nmap {nmap_flags[job['engine']]}, {job.get('agent_count')} agenți pe loturi disjuncte. Porturi selectate: {len(job['ports'])}. nmap gestionează ritmul și retransmisiile (--max-retries {job.get('retries')}). Starea 'filtered' raportată de nmap apare ca neconcludent, cu starea exactă în dovadă."
    retry = ''
section('Metodologie', method+retry+' Pentru porturile deschise se citește bannerul serviciului (citire pasivă, apoi o singură cerere inofensivă, eventual peste TLS), iar produsul și versiunea observate sunt căutate în NVD pentru candidați CVE. Fără exploatare sau evaziune. O conexiune reușită confirmă numai accesibilitatea portului. Un timeout este neconcludent. Detecția sau blocarea de către firewall necesită corelare cu logurile independente ale sistemului.')
section('Planificare',job.get('plan') or 'Plan fix validat de backend. Model AI neutilizat pentru planificare sau apel fără text disponibil.')
if job.get('provider') == 'ollama':
    section('Agenți locali', 'Ollama local, model: '+job.get('model','-')+'. Agenții au contexte separate și pot solicita numai unelte controlate pe loturile fixe alocate. Maximum 3 runde pentru loturi mari sau 4 pentru selecții mici. Rezultatele de rețea provin exclusiv din unelte. '+('Loturile sunt programate în paralel, cu plafon comun de conexiuni. Inferența este programată separat de Ollama.' if job.get('concurrency') else 'Ramurile rulează secvențial.'))
    for branch in job.get('branches',[]):
        allocation=', '.join(map(str,branch['ports'])) if len(branch['ports'])<=16 else f"{len(branch['ports'])} porturi (min {branch['ports'][0]}, max {branch['ports'][-1]})"
        p(f"{branch['role']} | {branch['status']} | lot: {allocation} | verificate: {branch.get('scanned','vezi tabelul')} | nescanate: {branch.get('unscanned_count',len(branch.get('unscanned',[])))} | eroare: {branch.get('error','-')}")
p('Rezultate observate','Heading2')
counts = {state:sum(r['state']==state for r in job['results']) for state in ('open','closed','inconclusive')}
p(f"Acoperire: {len(job['results'])}/{len(job['ports'])}. Deschise: {counts['open']}; închise: {counts['closed']}; neconcludente: {counts['inconclusive']}.")
displayed=sorted(job['results'],key=lambda r:r['port'])
if len(displayed)>256:
    displayed=[r for r in displayed if r['state']=='open'][:200]+[r for r in displayed if r['state']=='inconclusive'][:20]
    p(f"Raport sumarizat: tabelul include maximum 200 porturi deschise și 20 rezultate neconcludente ({len(displayed)} rânduri). Numărătorile de mai sus includ TOATE probele. Exportul JSON din aplicație păstrează fiecare rezultat, inclusiv porturile închise și rândurile omise.")
rows=[[Paragraph(x,styles['BodyText']) for x in ['Port TCP','Stare','Serviciu','Dovadă / banner']]]
for r in displayed:
    rows.append([Paragraph(escape(str(x)),styles['BodyText']) for x in [r['port'],r['state'],r['service']+(' (verificat din banner)' if r.get('service_verified') else ' (ipoteză după port)' if r['state']=='open' else ''),f"{r['evidence']} ({r['latency_ms']} ms)"+(f"\nBanner: {r['banner'][:160]}" if r.get('banner') else '')]])
if len(rows)>1:
    table=Table(rows,colWidths=[58,84,142,223],repeatRows=1,hAlign='LEFT')
    table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dfe9f3')),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),8),('LINEBELOW',(0,0),(-1,-1),.4,colors.HexColor('#d6dce4'))]))
    story.append(table)
else: p('Niciun rând pentru acest tabel. Consultă numărătorile și exportul JSON pentru probele finalizate.')
cve = job.get('cve') or {}
candidates = cve.get('findings', [])
if candidates:
    p('Candidați CVE (de verificat)', 'Heading1')
    s = cve.get('summary', {})
    p(f"Corelare CVE: {s.get('candidates',0)} candidați pentru {s.get('ports_with_cve',0)} porturi deschise; {s.get('kev',0)} în catalogul KEV; {s.get('critical',0)} critice; {s.get('online',0)} din {s.get('candidates',0)} din NVD live (potrivire pe versiunea din banner sau inventar, EPSS actual de la FIRST). Spre NVD/FIRST au fost trimise doar identificatorul CPE al produsului și ID-urile CVE, nu adresa țintei. NU se confirmă vulnerabilitatea și NU se execută niciun modul Metasploit; referințele la module sunt doar publice, pentru verificare manuală separată.")
    crows=[[Paragraph(x,styles['BodyText']) for x in ['Port','CVE','CVSS / EPSS','KEV','Produs','Potrivire / modul (referință)']]]
    for f in candidates:
        msf = (' | msf: '+f['msf_module']) if f.get('msf_module') else ''
        crows.append([Paragraph(escape(str(x)),styles['BodyText']) for x in [f['port'],f['cve'],f"{f['cvss']}"+(f" / {f['epss']*100:.1f}%" if f.get('epss') is not None else ''),'da' if f['kev'] else 'nu',f['product']+(' (NVD live)' if f.get('online') else ''),f['match']+msf]])
    ctable=Table(crows,colWidths=[36,92,38,30,92,219],repeatRows=1,hAlign='LEFT')
    ctable.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dfe9f3')),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),8),('LINEBELOW',(0,0),(-1,-1),.4,colors.HexColor('#d6dce4'))]))
    story.append(ctable)
    if cve.get('truncated',0) > 0:
        p(f"+{cve['truncated']} candidați suplimentari în exportul JSON.")
if job.get('review'):
    p('Verificare, istoric și inventar', 'Heading1')
    for line in job['review']['lines']: p(line)
section('Interpretare și limite',job.get('analysis') or 'Execuție parțială; analiza nu a fost finalizată.')
if job.get('analysis_ai') or job.get('summary_ai'):
    p('Textele AI de mai jos necesită verificare umană și pot conține erori. Tabelul și jurnalul uneltelor sunt sursa observațiilor măsurate. Numele serviciilor sunt întotdeauna ipoteze neverificate.')
if job.get('analysis_ai'): section('Analiză AI',job['analysis_ai'])
if job.get('summary_ai'): section('Concluzii AI',job['summary_ai'])
if job.get('provider') == 'openai':
    section('Consum API', 'Valorile de mai jos provin din răspunsurile API primite. Nu sunt estimări. Un apel întrerupt sau fără răspuns utilizabil poate avea consum care nu este disponibil aici; verifică evidența furnizorului. Consumul nu reprezintă un cost monetar.')
    for call in job['ai_calls']: p(f"{call['role']} | {call['model']} | input: {call['input_tokens']} | output: {call['output_tokens']} | total: {call['total_tokens']} | {call['status']}")
    if not job['ai_calls']: p('0 tokeni înregistrați. Nu s-a primit niciun răspuns API cu consum. Mod fără AI: '+str(not job['ai_enabled']))
story.append(PageBreak())
p('Jurnal de execuție','Heading1')
p(f"Țintă: {job['target']} | ID: {job['id']}")
p('Ore în UTC. Jurnalul documentează activitatea aplicației; corelarea cu logurile firewallului se face separat.')
for event in job['events']:
    p(f"{event['at']} | {event['role']}: {event['message']}")
def footer(canvas, doc):
    canvas.setFont('Helvetica',9);canvas.setFillColor(colors.HexColor('#596779'));canvas.drawString(44,27,'PortScope | Raport academic | Date observate + ipoteze marcate');canvas.drawRightString(551,27,str(doc.page))
doc.build(story,onFirstPage=footer,onLaterPages=footer)
sys.stdout.buffer.write(buffer.getvalue())
