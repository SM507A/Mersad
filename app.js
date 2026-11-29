'use strict';
const get = id => document.getElementById(id);
const views = {scanner:'Scanner',history:'Scan history',method:'Detection method'};
const query = 'mersad-reports-v1';
const feedKey = 'mersad-phishing-feed-v1';
let feed = new Set();
try { feed = new Set(JSON.parse(localStorage.getItem(feedKey) || '[]')); } catch {}
function canonical(url) {
  const normalized = new URL(url);
  normalized.hash = '';
  normalized.hostname = normalized.hostname.replace(/\.$/,'');
  return normalized.href;
}
function feedStatus(text) {
  get('feed-status').textContent = text || feed.size.toLocaleString() + ' phishing URLs in the imported database.';
  get('clear-feed').disabled = !feed.size;
}
get('feed').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    if (file.size > 2_000_000) throw Error('Choose a feed smaller than 2 MB.');
    const entries = new Set();
    for (const raw of (await file.text()).split(/\r?\n/)) {
      const line = raw.trim();
      if (!/^https?:\/\//i.test(line)) continue;
      try { entries.add(canonical(line)); } catch {}
    }
    if (!entries.size) throw Error('The file contains no valid HTTP or HTTPS URLs.');
    localStorage.setItem(feedKey,JSON.stringify([...entries]));
    feed = entries;
    feedStatus();
  } catch (error) { feedStatus('Feed was not imported. ' + error.message); }
};
get('clear-feed').onclick = () => {
  try {
    localStorage.removeItem(feedKey);
    feed.clear();
    feedStatus();
  } catch { feedStatus('Browser storage could not be cleared.'); }
};
feedStatus();
const shortened = new Set(['bit.ly','tinyurl.com','t.co','cutt.ly','is.gd','ow.ly']);
const reference = fetch('reference.json').then(response => {
  if (!response.ok) throw Error('Reference unavailable');
  return response.json();
}).catch(() => null);
let history = [];
try { history = JSON.parse(localStorage.getItem(query) || '[]'); } catch {}
if (!Array.isArray(history)) history = [];
const make = (tag, content, className) => {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
};
function navigate() {
  const route = Object.hasOwn(views,location.hash.slice(1)) ? location.hash.slice(1) : 'scanner';
  for (const id of Object.keys(views)) {
    get(id).hidden = id !== route;
    const link = document.querySelector('nav a[href="#' + id + '"]');
    link.classList.toggle('active',id === route);
    if (id === route) link.setAttribute('aria-current','page'); else link.removeAttribute('aria-current');
  }
  get('crumb').textContent = views[route];
  if (route === 'history') renderHistory();
}
function extract(message, manual) {
  const links = new Map();
  function add(raw) {
    try {
      const url = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw);
      if (!['http:','https:'].includes(url.protocol) || !url.hostname.includes('.') && !url.hostname.startsWith('[')) return false;
      links.set(url.href,url);
      return true;
    } catch { return false; }
  }
  if (manual && (/\s/.test(manual) || /^[a-z][a-z\d+.-]*:\/\//i.test(manual) && !/^https?:\/\//i.test(manual) || !add(manual))) {
    throw Error('Enter a valid HTTP or HTTPS URL.');
  }
  const matches = message.match(/(?:https?:\/\/|www\.)[^\s<>"“”]+|(?<![@\p{L}\p{N}.-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?\.)+[\p{L}]{2,}(?::\d{1,5})?(?:[/?#][^\s<>"“”]*)?/giu) || [];
  matches.forEach(raw => add(raw.replace(/[.,!?;:)\]}،؛؟]+$/u,'')));
  return [...links.values()];
}
function signals(text, rules) {
  return rules.filter(([pattern]) => pattern.test(text)).map(([,label,points]) => ({label,points}));
}
function assess(message, urls, db) {
  const messageSignals = signals(message,[
    [/urgent|immediately|within \d+ hours?|act now|فور[ًاا]|عاجل/i,'Urgency or short deadline',20],
    [/suspend(?:ed)?|blocked|deactivated|account closure|سيتم إيقاف|حظر حساب/i,'Threat of suspension or loss of access',20],
    [/password|one.time (?:code|password)|\botp\b|verify your (?:account|identity)|كلمة المرور|رمز التحقق/i,'Account verification or credentials mentioned',22],
    [/fee|payment|credit card|refund|رسوم|بطاقة|ادفع/i,'Payment or refund language',12],
    [/claim your prize|you(?:’|')?ve won|ربحت|جائزتك/i,'Unexpected prize offer',18]
  ]);
  const links = urls.map(url => {
    const host = url.hostname.replace(/\.$/,'');
    const known = db && Object.hasOwn(db.knownHosts,host) ? db.knownHosts[host] : null;
    const listed = feed.has(canonical(url));
    const demo = Boolean(db?.demoHosts.includes(host));
    const findings = signals(host,[
      [/^\[|^\d+\.\d+\.\d+\.\d+$/,'IP address used as hostname',30],
      [/^xn--|\.xn--/i,'Internationalized hostname encoded as Punycode',12]
    ]);
    if (shortened.has(host)) findings.push({label:'Link shortener obscures the destination',points:22});
    if (url.username || url.password) findings.push({label:'URL contains user information before the hostname',points:35});
    if (url.protocol === 'http:') findings.push({label:'Link uses unencrypted HTTP',points:14});
    if (!known && /(?:^|[.-])(login|verify|secure|account|support|update)(?:[.-]|$)/i.test(host)) findings.push({label:'Account or support wording in the hostname',points:16});
    if (listed) findings.push({label:'Exact URL match in your imported phishing database',points:100});
    if (demo) findings.push({label:'Matched a simulated phishing entry in the reference list',points:60});
    return {host,protocol:url.protocol.slice(0,-1).toUpperCase(),port:url.port,path:url.pathname,hasQuery:Boolean(url.search),known,demo,listed,findings,score:Math.min(100,total(findings))};
  });
  return {date:new Date().toISOString(),score:Math.min(100,total(messageSignals)+Math.max(0,...links.map(link=>link.score))),messageSignals,links,database:Boolean(db),importedCount:feed.size};
}
const total = findings => findings.reduce((sum,signal)=>sum+signal.points,0);
const rating = score => score >= 50 ? ['Suspected phishing','high'] : score >= 25 ? ['Needs review','review'] : ['Low risk','low'];
function showReport(report) {
  const [label,tone] = rating(report.score);
  const box = make('div',undefined,'scorebox');
  const line = make('div',undefined,'scoreline ' + tone);
  const meter = make('progress',undefined,'meter ' + tone);
  meter.max = 100;
  meter.value = report.score;
  meter.setAttribute('aria-label','Overall risk score');
  line.append(make('strong',label),make('b',report.score + '%'));
  box.append(line,meter,make('p','Rule-based risk score'));
  const result = get('result');
  result.replaceChildren(box,make('h3','Message signals','result-title'));
  result.append(renderSignals(report.messageSignals,'No message signals detected.'));
  result.append(make('h3','Link previews','result-title'));
  if (!report.links.length) result.append(make('p','No URLs detected.'));
  for (const link of report.links) {
    const details = make('details',undefined,'preview');
    const [linkLabel,linkTone] = rating(link.score);
    details.open = report.links.length === 1;
    details.append(make('summary','Link assessment · ' + linkLabel + ' · ' + link.score + '%',linkTone));
    const hostname = make('h4',link.host);
    hostname.dir = 'ltr';
    details.append(hostname,make('p',link.protocol + (link.port ? ' · Port ' + link.port : '') + (link.hasQuery ? ' · Contains query parameters' : '')));
    if (link.path) details.append(make('code',link.path));
    const match = link.demo ? 'Reference match: simulated phishing domain' : link.known ? 'Reference match: ' + link.known : report.database ? 'No match in the local reference list' : 'Local reference list unavailable';
    details.append(make('p',match));
    if (report.importedCount) details.append(make('p',link.listed ? 'Exact match in imported database' : 'No exact match in imported database'));
    details.append(renderSignals(link.findings,'No URL signals detected.'));
    result.append(details);
  }
}
function renderSignals(findings, fallback) {
  if (!findings.length) return make('p',fallback);
  const list = make('ul',undefined,'checks');
  findings.forEach(({label,points})=>list.append(make('li',label + ' (+' + points + ')')));
  return list;
}
function renderHistory() {
  const records = get('records');
  records.replaceChildren();
  get('export').disabled = !history.length;
  if (!history.length) records.append(make('p','No scans yet. Run a scan to save a report.'));
  history.forEach(report => {
    const record = make('div',undefined,'row');
    const intro = make('div');
    const domain = report.links[0]?.host || 'Message scan';
    const [label,tone] = rating(report.score);
    intro.append(make('strong',domain),make('p',label + ' · ' + report.score + '%',tone),make('p',new Date(report.date).toLocaleString()));
    const view = make('button','View','secondary');
    view.type = 'button';
    view.onclick = () => {showReport(report);location.hash = 'scanner';};
    record.append(intro,view);
    records.append(record);
  });
}
get('scan').addEventListener('submit',async event => {
  event.preventDefault();
  const message = get('message').value.trim();
  const url = get('url').value.trim();
  const error = get('error');
  const submit = event.submitter || get('scan').querySelector('[type=submit]');
  error.hidden = true;
  submit.disabled = true;
  try {
    if (!message && !url) throw Error('Paste a message or enter a URL to start.');
    const urls = extract(message,url);
    const report = assess(message,urls,await reference);
    showReport(report);
    const summary = {...report,links:report.links.map(({path,...link})=>link)};
    history = [summary,...history].slice(0,50);
    try { localStorage.setItem(query,JSON.stringify(history)); }
    catch {
      get('storage-status').textContent = 'Browser storage is unavailable. Reports are saved for this session only.';
      get('storage-status').hidden = false;
    }
  } catch (problem) {
    error.textContent = problem.message;
    error.hidden = false;
  } finally {submit.disabled = false;}
});
get('example').onclick = () => {
  get('message').value = 'Urgent: your parcel is on hold. Pay the delivery fee immediately to avoid a return: https://parcel-support.example/confirm';
  get('url').value = '';
  get('error').hidden = true;
  get('message').focus();
};
get('export').onclick = () => {
  const blob = new Blob([JSON.stringify(history,null,2)],{type:'application/json'});
  const href = URL.createObjectURL(blob);
  const anchor = make('a');
  anchor.href = href;
  anchor.download = 'mersad-scan-history.json';
  anchor.click();
  setTimeout(()=>URL.revokeObjectURL(href),1000);
};
addEventListener('hashchange',navigate);
navigate();
