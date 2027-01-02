'use strict';

// --- Language, elements, requests -------------------------------------------------

const store = {
  get(name, fallback) { try { return localStorage.getItem('eh.' + name) ?? fallback; } catch { return fallback; } },
  set(name, value) { try { localStorage.setItem('eh.' + name, value); } catch { /* private window */ } },
};
let lang = store.get('lang', 'vi');
const t = (vi, en) => lang === 'vi' ? vi : en;
// An invited person on the internet: everything of class "own" is hidden, and refused anyway.
const guest = document.documentElement.dataset.guest === '1';
const beat = guest ? 3000 : 1000;

// Texts of the program itself are English; these are the ones a person meets here.
const phrases = [
  [/^Ready\. Press D.*/, () => 'Sẵn sàng.'],
  [/^(\d+) open ports, (\d+) weaknesses$/, m => `${m[1]} cổng mở, ${m[2]} lỗ hổng`],
  [/^Loaded (\d+) device\(s\).*/, m => `Đã nạp ${m[1]} thiết bị.`],
  [/^Probing (\d+) enabled.*/, m => `Đang kiểm tra ${m[1]} thiết bị…`],
  [/^Probe cycle complete: (\d+).*/, m => `Đã kiểm tra ${m[1]} thiết bị.`],
  [/^Probe cycle cancelled.*/, () => 'Đã dừng lượt kiểm tra.'],
  [/^Discovering (\S+?)\.\.\.$/, m => `Đang quét ${m[1]}…`],
  [/^Discovery complete: (\d+) active host\(s\) on (.*)/, m => `Quét xong ${m[2]}: ${m[1]} máy trả lời.`],
  [/^Discovery cancelled: (\d+).*/, m => `Đã dừng quét, thấy ${m[1]} máy.`],
  [/^Cancelling.*/, () => 'Đang dừng…'],
  [/^Operation already in progress.*/, () => 'Một lượt quét hoặc kiểm tra khác đang chạy.'],
  [/^No enabled devices.*/, () => 'Chưa có thiết bị nào được bật giám sát.'],
  [/^Added device (.*)\.$/, m => `Đã thêm ${m[1]}.`],
  [/^Updated device.*/, () => 'Đã cập nhật thiết bị.'],
  [/^Removed device.*/, () => 'Đã xóa thiết bị.'],
  [/^Removed (\d+) resolved.*/, m => `Đã xóa ${m[1]} cảnh báo đã xong.`],
  [/^Duplicate IPv4 address: (.*)/, m => `Địa chỉ ${m[1]} đã có trong danh sách.`],
  [/^(.+) does not accept this key or user$/, m => `${m[1]} không nhận khóa hoặc người dùng này.`],
  [/^Look at what will be sent first$/, () => 'Hãy xem trước nội dung sẽ gửi.'],
  [/^Write why the case is opened again$/, () => 'Hãy ghi vì sao mở lại vụ này.'],
  [/^This device already has an open case$/, () => 'Máy này đã có một vụ khác đang mở.'],
  [/^The case cannot change to that state$/, () => 'Vụ này không chuyển được sang trạng thái đó. Hãy tải lại trang.'],
  [/^Write a note first$/, () => 'Hãy viết ghi chú trước.'],
  [/^Cannot write cases\.json.*/, () => 'Không ghi được cases.json trong thư mục dữ liệu.'],
  [/^(.+) cannot be reached: (.*)/, m => `Không kết nối được tới ${m[1]}: ${m[2]}`],
  [/^(.+) answered with status (\d+)$/, m => `${m[1]} trả lời mã lỗi ${m[2]}. Hãy kiểm tra lại địa chỉ.`],
  [/^(.+) sent an (unreadable answer|answer without a list)$/, m => `Địa chỉ này không trả lời như ${m[1]}. Hãy kiểm tra lại.`],
  [/^(.+) redirects elsewhere.*/, m => `${m[1]} chuyển sang địa chỉ khác; hãy nhập địa chỉ cuối cùng.`],
  [/^(.+) needs: .*/, m => `Hãy điền đủ thông tin để nối ${m[1]}.`],
  [/^The address must start with.*/, () => 'Địa chỉ phải bắt đầu bằng http:// hoặc https://.'],
  [/^UDP port (\d+) is in use.*/, m => `Cổng UDP ${m[1]} đang bị chương trình khác dùng.`],
  [/^SNMP session refused.*/, () => 'Chưa có tài khoản SNMP. Bấm Tài khoản SNMP để nhập.'],
  [/^SNMP timeout.*/, () => 'Thiết bị không trả lời SNMP: kiểm tra địa chỉ, tên cộng đồng hoặc tài khoản, và cổng UDP 161.'],
  [/^SNMP request rejected.*/, () => 'Thiết bị từ chối yêu cầu SNMP này.'],
  [/^This device answers SNMP but reports no ports.*/, () => 'Thiết bị trả lời SNMP nhưng không báo cổng nào.'],
  [/^Enter the IPv4 address of a device in the local.*/, () => 'Nhập địa chỉ IPv4 của thiết bị trong mạng nội bộ.'],
  [/^SNMPv3 passwords have at least.*/, () => 'Mật khẩu SNMPv3 cần ít nhất 8 ký tự.'],
  [/^Use at most 128 plain.*/, () => 'Chỉ dùng tối đa 128 ký tự không dấu.'],
  [/^At most (\d+) SNMP devices$/, m => `Tối đa ${m[1]} thiết bị SNMP.`],
  [/^The map is already being drawn$/, () => 'Sơ đồ đang được vẽ.'],
  [/^this build has no Net-SNMP.*/, () => 'Bản này được build khi máy chưa có Net-SNMP (libsnmp-dev).'],
  [/^Enter an address of the local network.*/, () => 'Nhập địa chỉ trong mạng nội bộ, ví dụ 192.168.1.20:514.'],
  [/^Enter the address of the server only.*/, () => 'Chỉ nhập địa chỉ máy chủ, ví dụ http://192.168.1.10:9090.'],
  [/^Use https:\/\/ for a server outside.*/, () => 'Máy chủ ngoài mạng nội bộ phải dùng https://, nếu không khóa sẽ bị đọc trên đường đi.'],
  [/^The package is not intact, so nothing was added.*/, () => 'Gói không còn nguyên vẹn nên không ghi thêm. Bấm Kiểm tra để xem lý do.'],
  [/^The package was handed over and waits for: (.*)$/, m => `Gói đã bàn giao, đang chờ ${m[1]} xác nhận nhận.`],
  [/^The package belongs to: (.*?)\. Use that name.*/, m => `Người đang giữ gói là ${m[1]}. Hãy nhập đúng tên đó ở ô Người thực hiện, hoặc bàn giao trước.`],
  [/^Write a note \(at most.*/, () => 'Hãy viết ghi chú (tối đa 2000 ký tự).'],
  [/^Give the name of the person.*/, () => 'Hãy ghi tên người thực hiện (tối đa 120 ký tự).'],
  [/^Another program is writing to this package.*/, () => 'Gói đang được chương trình khác ghi, hoặc không có quyền ghi.'],
  [/^Cannot create a folder in (.*)$/, m => `Không tạo được thư mục trong ${m[1]}.`],
  [/^Give an IPv4 address$/, () => 'Hãy nhập một địa chỉ IPv4.'],
  [/^local port (\d+) is not available$/, m => `Cổng ${m[1]} đang được chương trình khác dùng.`],
  [/^Enter a number from (\d+) to (\d+)/, m => `Nhập một số từ ${m[1]} đến ${m[2]}.`],
  [/^Enter (\d+) to (\d+)( hours)?/, m => `Nhập từ ${m[1]} đến ${m[2]}${m[3] ? ' giờ' : ''}.`],
  [/^Enter a whole number.*/, () => 'Nhập một số nguyên.'],
  [/^Enter a source or a device.*/, () => 'Nhập địa chỉ nguồn hoặc địa chỉ máy. Không thể bỏ qua cho cả mạng.'],
  [/^A break-in and an attack chain.*/, () => 'Dấu hiệu đã bị đăng nhập trái phép và chuỗi tấn công luôn được báo, không thể bỏ qua.'],
  [/^Too many entries.*/, () => 'Danh sách đã đầy. Hãy xóa bớt mục cũ.'],
  [/^Nothing was learned yet.*/, () => 'Chưa học được gì. Cần có nhật ký gửi tới trước.'],
  [/^Enter an IPv4 address.*/, () => 'Nhập một địa chỉ IPv4, ví dụ 192.168.1.1.'],
  [/^Ports are numbers.*/, () => 'Cổng là số từ 1 đến 65535, ví dụ 22, 80.'],
  [/^At most (\d+) ports/, m => `Tối đa ${m[1]} cổng mỗi lần.`],
  [/^Ports are checked on local.*/, () => 'Chỉ kiểm tra cổng trên địa chỉ nội bộ và thiết bị trong danh sách của bạn.'],
  [/^Outside the authorised scope: (.*)\. Blocked and logged\.$/, m => `Ngoài phạm vi được phép: ${m[1]}. Đã chặn và ghi vào nhật ký.`],
  [/^scope\.json cannot be read.*/, () => 'Không đọc được scope.json trong thư mục dữ liệu, nên mọi lượt quét đều bị chặn. Hãy sửa hoặc xóa file đó.'],
  [/^Cannot write scope\.json.*/, () => 'Không ghi được scope.json trong thư mục dữ liệu.'],
  [/^Cannot write audit\.jsonl.*/, () => 'Không ghi được nhật ký audit.jsonl nên đã dừng, chưa làm gì.'],
  [/^Scope: an IPv4 address, a network.*/, () => 'Nhập một IPv4, một dải như 192.168.1.0/24, hoặc một tên máy.'],
  [/^This range is too wide.*/, () => 'Dải này quá rộng. Ngoài mạng nội bộ, mỗi lần khai báo tối đa một dải /24.'],
  [/^Scope: at most 300 characters.*/, () => 'Phần người cho phép dài tối đa 300 ký tự.'],
  [/^Scope: at most 200 entries.*/, () => 'Khai báo được tối đa 200 mục tiêu.'],
  [/^Outside the local network, write who.*/, () => 'Mục tiêu ngoài mạng nội bộ: hãy ghi ai cho phép hoặc văn bản nào.'],
  [/^This target is not in the scope$/, () => 'Mục tiêu này không có trong phạm vi.'],
  [/^No scanner is installed.*/, () => 'Máy này chưa cài bộ quét nào (nmap, naabu hoặc nuclei).'],
  [/^A device needs a name.*/, () => 'Thiết bị cần có tên, tối đa 100 ký tự.'],
  [/^The device no longer exists.*/, () => 'Thiết bị không còn tồn tại.'],
  [/^Choose a network this computer.*/, () => 'Chọn một mạng mà máy này đang nối vào, tối đa 1024 địa chỉ.'],
  [/^A capture is already running.*/, () => 'Một lượt bắt gói khác đang chạy.'],
  [/^Choose an interface.*/, () => 'Chọn một card mạng trong danh sách.'],
  [/^No capture interface available.*/, () => 'Không có card nào bắt gói được. Hãy chạy Eye Horus bằng quyền quản trị.'],
  [/^Trace restricted.*/, () => 'Chỉ dò đường tới địa chỉ trong mạng máy này đang nối vào.'],
  [/^Duration must.*/, () => 'Thời gian phải từ 1 đến 300 giây.'],
  [/^This page belongs to an earlier run.*/, () => 'Trang này thuộc lần chạy trước. Hãy mở lại Eye Horus.'],
  [/^Enter your invitation code again.*/, () => 'Hãy nhập lại mã mời.'],
  [/^Enter the name of the person.*/, () => 'Nhập tên người được mời, tối đa 60 ký tự.'],
  [/^At most 50 people.*/, () => 'Mời được tối đa 50 người.'],
  [/^cloudflared is not installed.*/, () => 'Máy này chưa cài cloudflared.'],
  [/^cloudflared could not be started.*/, () => 'Không khởi động được cloudflared.'],
  [/^Enter the address you chose.*/, () => 'Nhập địa chỉ bạn đã chọn, ví dụ eye.example.com.'],
  [/^This is not a tunnel token.*/, () => 'Đây không phải token của tunnel. Token bắt đầu bằng eyJ.'],
  [/^Port 8766 is used.*/, () => 'Cổng 8766 đang bị chương trình khác dùng.'],
  [/^Provided Tunnel token is not valid.*/, () => 'Cloudflare không nhận token này. Hãy chép lại từ trang Cloudflare.'],
  [/^failed to request quick Tunnel.*/, () => 'Không xin được link từ Cloudflare. Hãy kiểm tra máy có Internet rồi thử lại.'],
  [/^edge discovery.*/, () => 'Không tới được máy chủ Cloudflare. Hãy kiểm tra Internet, DNS và tường lửa (cổng ra 7844).'],
  [/^No Wi-Fi driver.*|^No Wi-Fi adapter found.*/, () => 'Không tìm thấy card Wi-Fi.'],
  [/^A new scan could not.*|^No new scan completed.*/, () => 'Chưa quét mới được, đang hiện kết quả hệ điều hành đã lưu.'],
  [/^macOS hides names.*/, () => 'macOS ẩn tên mạng cho đến khi ứng dụng dòng lệnh được phép dùng Vị trí.'],
  [/^The Windows WLAN AutoConfig.*/, () => 'Dịch vụ WLAN AutoConfig của Windows đang tắt.'],
  [/^Wi-Fi scanning is not supported.*/, () => 'Hệ điều hành này không hỗ trợ quét Wi-Fi.'],
  [/^Disconnected, or associated.*/, () => 'chưa kết nối'],
  [/^Some fields may require location.*|^CoreWLAN can restrict.*/, () => 'một số mục cần bật quyền Vị trí'],
  [/^High RTT: ([\d.]+) ms \(threshold: ([\d.]+) ms\)/, m => `Độ trễ cao: ${Number(m[1]).toFixed(0)} ms (ngưỡng ${Number(m[2]).toFixed(0)} ms)`],
  [/^(TIMEOUT|NO_REPLY).*/, () => 'Không phản hồi'],
  [/^REFUSED.*/, () => 'Từ chối kết nối'],
  [/^ERROR(: )?/, () => 'Lỗi kiểm tra '],
];
function say(text) {
  if (!text) return '';
  if (lang !== 'vi') return text.replace(/^(TIMEOUT|NO_REPLY).*/, 'No reply').replace(/^High RTT: ([\d.]+) ms \(threshold: ([\d.]+) ms\)/, (_, a, b) => `High latency: ${Number(a).toFixed(0)} ms (limit ${Number(b).toFixed(0)} ms)`).replace(/ \| C(ompleted c)?ycle.*$/, '').replace('Ready. Press D to discover LAN or S to probe devices.', 'Ready.');
  for (const [pattern, text2] of phrases) {
    const match = text.match(pattern);
    if (match) return pattern.source.startsWith('^ERROR') ? text.replace(pattern, text2(match)) : text2(match);
  }
  return text;
}

// h('button.main', {onclick}, 'text'): text always goes in as text, never as HTML.
function h(spec, props, ...children) {
  const [tag, ...classes] = spec.split('.');
  const node = document.createElement(tag || 'div');
  if (classes.length) node.className = classes.join(' ');
  if (props && (typeof props !== 'object' || props instanceof Node || Array.isArray(props))) { children.unshift(props); props = null; }
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'color') node.style.setProperty('--c', value.startsWith('--') ? `var(${value})` : value);
    else if (name === 'width') node.style.width = value;
    else if (name in node && typeof value !== 'string') node[name] = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...children.flat(3).filter(c => c !== null && c !== undefined && c !== false));
  return node;
}
function s(tag, attributes, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attributes || {})) node.setAttribute(name, value);
  node.append(...children.filter(Boolean));
  return node;
}

class Refused extends Error { constructor(text, raw) { super(text); this.raw = raw || ''; } }
async function answer(response) {
  const data = await response.json();
  if (!response.ok || data.error) throw new Refused(say(data.error) || 'HTTP ' + response.status, data.error);
  return data;
}
const query = values => new URLSearchParams(values || {}).toString();
const read = (name, values) => fetch(`/api/${name}?${query(values)}`).then(answer);
const act = (name, values) => fetch('/api/' + name, { method: 'POST', headers: { 'X-Eye-Horus': '1' }, body: new URLSearchParams(values || {}) }).then(answer);

function toast(text, bad) {
  const node = h(bad ? 'div.toast.bad' : 'div.toast', text);
  document.getElementById('toasts').append(node);
  setTimeout(() => node.remove(), bad ? 9000 : 4500);
}
// Runs the action of a button: the button waits with it and a failure is shown.
async function doing(button, work) {
  if (button) button.disabled = true;
  try { return await work(); } catch (error) {
    toast(error instanceof Refused ? error.message : t('Không kết nối được với Eye Horus.', 'Cannot reach Eye Horus.'), true);
  } finally { if (button) button.disabled = false; }
}

// --- Numbers and time -------------------------------------------------------------

const digits = (v, n) => v.toLocaleString(lang === 'vi' ? 'vi-VN' : 'en-US', { maximumFractionDigits: n, minimumFractionDigits: 0 });
function scaled(v, base, units) {
  let i = 0;
  while (v >= base && i < units.length - 1) { v /= base; i++; }
  return [digits(v, v >= 100 || i === 0 ? 0 : v >= 10 ? 1 : 2), units[i]];
}
const bitRate = bytes => scaled(bytes * 8, 1000, ['b/s', 'kb/s', 'Mb/s', 'Gb/s']);
const rateText = bytes => bitRate(bytes).join(' ');
const sizeText = bytes => scaled(bytes, 1024, ['B', 'KB', 'MB', 'GB', 'TB']).join(' ');
const ms = v => v === null || v === undefined ? '–' : digits(v, v < 10 ? 1 : 0) + ' ms';
const when = iso => { const d = new Date(iso); return isNaN(d) ? '–' : Charts.full(d.getTime()); };
const byIp = (a, b) => a.split('.').reduce((n, p) => n * 256 + Number(p), 0) - b.split('.').reduce((n, p) => n * 256 + Number(p), 0);

// --- Shared pieces ----------------------------------------------------------------

const marks = {
  good: 'M6 0a6 6 0 1 0 0 12A6 6 0 0 0 6 0z', warn: 'M6 0l6 12H0z',
  bad: 'M2 0l4 4 4-4 2 2-4 4 4 4-2 2-4-4-4 4-2-2 4-4-4-4z', idle: 'M0 4.5h12v3H0z',
};
const mark = kind => s('svg', { viewBox: '0 0 12 12', 'aria-hidden': 'true' }, s('path', { d: marks[kind] }));
const healths = {
  online: ['good', 'Hoạt động', 'Online'], degraded: ['warn', 'Chập chờn', 'Degraded'],
  down: ['bad', 'Mất kết nối', 'Unreachable'], error: ['warn', 'Lỗi đo', 'Check failed'],
  unknown: ['idle', 'Chưa kiểm tra', 'Not checked'], off: ['idle', 'Đang tắt', 'Paused'],
};
const healthText = key => t(healths[key][1], healths[key][2]);
const healthBadge = key => h(`span.state.${healths[key][0]}`, mark(healths[key][0]), healthText(key));
function serviceChip(service) {
  const open = service.status === 'RESPONDING', known = service.status !== 'ERROR';
  const kind = open ? 'good' : known ? 'bad' : 'idle';
  return h(`span.chip.${kind}`, { title: open ? t('Mở, ', 'Open, ') + ms(service.rtt) : say(service.status) }, mark(kind), String(service.port));
}
const panel = (title, tools, ...content) => h('section.panel', title || tools ? h('header', title ? h('h2', title) : null, tools) : null, content);
const empty = (...content) => h('div.empty', ...content);
function segments(options, value, change, label) {
  const box = h('div.seg', { role: 'group', 'aria-label': label });
  const paint = now => [...box.children].forEach((b, i) => b.setAttribute('aria-pressed', String(options[i][0] === now)));
  box.append(...options.map(([key, text]) => h('button', { type: 'button', onclick: () => { paint(key); change(key); } }, text)));
  paint(value);
  return box;
}
function bars(rows, format) {
  const max = Math.max(1, ...rows.map(r => r.value));
  return h('div.bars', rows.map(r => h('div.bar', { title: r.title }, h('span', r.name),
    h('span.track', h('i', { color: r.color || '--s1', width: r.value / max * 100 + '%' })), h('span.num', format(r.value)))));
}
function table(heads, rows, rowProps) {
  return h('div.scroll', h('table', h('thead', h('tr', heads.map(x => x instanceof Node ? x : h(x.num ? 'th.num' : 'th', x.num || x)))),
    h('tbody', rows.map((cells, i) => h('tr', rowProps ? rowProps(i) : null, cells.map((c, k) => c instanceof HTMLTableCellElement ? c : h(heads[k] && heads[k].num ? 'td.num' : 'td', c)))))));
}
const key = (name, color, box) => h(box ? 'span.key.box' : 'span.key', h('i', { color }), name);
const copyLine = text => h('div.command', h('code', text), h('button', {
  onclick: async e => {
    try { await navigator.clipboard.writeText(text); e.target.textContent = t('Đã chép', 'Copied'); } catch { getSelection().selectAllChildren(e.target.previousSibling); }
  },
}, t('Chép', 'Copy')));

// What a statement rests on: where it was read, when, and what was seen. A guess says that it is one.
const proofLine = p => p ? h('div.proof', h('span', h('b', t('Dẫn chứng: ', 'Evidence: ')), `${p.source || t('không rõ nguồn', 'unknown source')}, ${p.at ? Charts.full(p.at * 1000) : t('không rõ thời điểm', 'time not known')}`), p.detail ? p.detail.split(' | ').map(x => h('code', x)) : null, p.guess ? h('span.guess', t('Kết luận là suy đoán, chưa kiểm tra', 'The conclusion is a guess, not tested')) : null) : null;
const logLines = lines => lines && lines.length ? h('div.proof', h('b', t('Dẫn chứng trong nhật ký', 'Evidence in the log')), lines.map(l => h('code', `${Charts.full(l.time * 1000)}  ${l.text}`))) : h('div.proof', t('Dòng nhật ký gốc không được lưu cho cảnh báo này.', 'The original log line was not kept for this alert.'));
const reasonList = items => h('ul.reasons', items.map(x => h('li', lang === 'vi' ? x.vi : x.en, x.points ? h('span.soft.small', ` +${x.points}`) : null, proofLine(x.proof))));
const fold = (title, ...content) => h('details.fold', h('summary', title), h('div.stack', ...content));
// A page that refreshes by itself keeps open what the reader opened.
function repaint(box, ...content) {
  const name = d => d.dataset.id || d.firstChild.textContent.replace(/\d+/g, ''), open = new Set([...box.querySelectorAll('details[open]')].map(name));
  box.replaceChildren(...content);
  for (const d of box.querySelectorAll('details')) d.open = open.has(name(d));
}

const dialog = document.getElementById('dialog');
let dialogClosed = null;
function openDialog(content, closed) {
  const done = dialogClosed;
  dialogClosed = null;
  if (dialog.open && done) done();
  dialog.replaceChildren(content);
  dialogClosed = closed || null;
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
dialog.addEventListener('close', () => { if (dialog.open) return; const done = dialogClosed; dialogClosed = null; dialog.replaceChildren(); if (done) done(); });
dialog.addEventListener('click', e => { if (e.target === dialog) dialog.close(); });
function confirmThen(text, action, label) {
  openDialog(h('div.stack', h('h2', text), h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Giữ lại', 'Keep')),
    h('button.main', { onclick: () => { dialog.close(); action(); } }, label))));
}

// Every scan is refused outside the scope the user declared. Then the page asks for the
// permission and, once it is written down, does the work again.
async function inScope(work) {
  try { return await work(); } catch (error) {
    const outside = /^Outside the authorised scope: (.*)\. Blocked/.exec(error.raw || '');
    if (!outside) throw error;
    const target = h('input', { value: outside[1].split(', ')[0], autocapitalize: 'none', spellcheck: 'false' }), note = h('input', { maxlength: '300', placeholder: t('Ví dụ: mạng nhà tôi; hợp đồng số 12 với công ty A', 'e.g. my home network; contract 12 with company A') });
    const go = h('button.main', { onclick: () => doing(go, async () => { await act('scope/add', { target: target.value.trim(), note: note.value.trim() }); dialog.close(); await inScope(work); }) }, t('Tôi được phép, thêm và làm tiếp', 'I am allowed: add it and go on'));
    openDialog(h('div.stack', h('h2', t('Ngoài phạm vi được phép', 'Outside the authorised scope')),
      h('p', t(`Eye Horus đã chặn việc này vì chưa ai khai báo là được phép quét ${outside[1]}. Lần chặn đã ghi vào nhật ký.`, `Eye Horus blocked this because nobody declared a permission to scan ${outside[1]}. The refusal is in the log.`)),
      h('p.soft', t('Chỉ khai báo máy của bạn, hoặc máy mà chủ sở hữu đã cho phép bằng văn bản. Quét máy của người khác khi chưa được phép có thể là phạm pháp.', 'Declare only what is yours, or what its owner allowed in writing. Scanning what belongs to others without permission can be a crime.')),
      h('label.field', t('Mục tiêu được phép', 'Authorised target'), target), h('label.field', t('Ai cho phép, văn bản nào', 'Who gave permission, which document'), note),
      h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Không quét', 'Do not scan')), go)));
    return null;
  }
}

// --- State from the program -------------------------------------------------------

let state = { revision: 0, devices: [], alerts: [], monitoring: false, interval: 15, message: '' };
let network = { interfaces: [], routes: [], dns: [], neighbors: [], main: '', host: '' };
let page = null, connected = true, knownAlerts = null, stopped = false;
const deviceName = ip => (state.devices.find(d => d.ip === ip) || {}).name || ip;
const publicIp = ip => !/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);

function announceAlerts() {
  const active = state.alerts.filter(a => a.active);
  const now = new Set(active.map(a => a.ip + a.time));
  if (knownAlerts) for (const alert of active) {
    if (knownAlerts.has(alert.ip + alert.time)) continue;
    const text = `${deviceName(alert.ip)}: ${say(alert.message)}`;
    toast(text, true);
    if (store.get('notify', '0') === '1' && 'Notification' in window && Notification.permission === 'granted') new Notification('Eye Horus', { body: text });
  }
  knownAlerts = now;
}
async function refreshState(force) {
  try {
    const next = await read('state', { revision: force ? 0 : state.revision });
    if (!connected) { connected = true; document.getElementById('lost').hidden = true; }
    if (next.devices) {
      state = next;
      announceAlerts();
      paintFrame();
      if (page && page.state) page.state();
    }
  } catch (error) {
    connected = false;
    if (guest && error instanceof Refused) { location.reload(); return; }
    const lost = document.getElementById('lost');
    lost.textContent = stopped ? t('Eye Horus đã dừng. Bạn có thể đóng trang này.', 'Eye Horus has stopped. You can close this page.')
      : error instanceof Refused ? error.message : t('Không còn kết nối với Eye Horus. Nếu cửa sổ chương trình đã đóng, hãy mở lại Eye Horus.', 'The connection to Eye Horus is gone. If its window was closed, start Eye Horus again.');
    lost.hidden = false;
  }
}
const refreshNetwork = async () => { network = await read('network'); return network; };

// --- Frame: navigation and the bar on top -----------------------------------------

const icons = {
  overview: 'M2 10h4l2-6 4 12 2-6h4', traffic: 'M5 16V4M5 4L2 7M5 4l3 3M14 4v12M14 16l-3-3M14 16l3-3',
  devices: 'M3 4h14v9H3zM7 17h6M10 13v4', capture: 'M3 4h14L12 10v6l-4-2v-4z', wifi: 'M2 8a12 12 0 0 1 16 0M5 11.5a7.5 7.5 0 0 1 10 0M10 15.5h.01',
  map: 'M10 3v4M4 13v-3h12v3M8 3h4v4H8zM2 13h4v4H2zM14 13h4v4h-4z', tools: 'M4 4l12 12M12 4l4 4-3 1-2-2zM4 16l5-5',
  hub: 'M5 5m-2.5 0a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M15 7m-2.5 0a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M8 15m-2.5 0a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M7.5 5.5l5 1M5.7 7.4l1.5 5.2M13.3 8.8l-3.6 4.4',
  flow: 'M3 5h5v4H3zM12 5h5v4h-5zM12 13h5v4h-5zM8 7h4M14.5 9v4M12 15H5.5V9', soc: 'M3 6h14v10H3zM7 6V4h6v2M3 10h14', assess: 'M9 3a6 6 0 1 0 0 12a6 6 0 1 0 0-12M13.5 13.5L17 17M9 6v3h3', investigate: 'M4 5h8M4 10h6M4 15h4M12 12l2 2 4-4',
  scope: 'M10 2l7 3v5c0 4-3 7-7 8-4-1-7-4-7-8V5zM10 7v4M10 13.5h.01',
  siem: 'M4 3h12v14H4zM7 7h6M7 10h6M7 13h3', ransom: 'M4 9h12v8H4zM7 9V6a3 3 0 0 1 6 0v3M10 12v2',
  advisor: 'M10 2l7 3v5c0 4-3 7-7 8-4-1-7-4-7-8V5zM7 10l2 2 4-4',
  online: 'M10 3a7 7 0 1 0 0 14a7 7 0 1 0 0-14M3 10h14M10 3c-5 5-5 9 0 14c5-5 5-9 0-14', alerts: 'M10 3a5 5 0 0 1 5 5v4l2 2H3l2-2V8a5 5 0 0 1 5-5zM8 17h4',
};
const pages = {};
const names = () => ({
  overview: t('Tổng quan', 'Overview'), flow: t('Quy trình', 'Workflow'), soc: t('Vụ việc', 'Cases'), assess: t('Quét lỗ hổng', 'Weakness scan'), scope: t('Phạm vi, nhật ký', 'Scope and log'), investigate: t('Điều tra từng bước', 'Investigation steps'), traffic: t('Lưu lượng', 'Traffic'), devices: t('Thiết bị', 'Devices'), alerts: t('Cảnh báo', 'Alerts'),
  hub: t('Liên kết', 'Linked view'), siem: t('Nhật ký bảo mật', 'Security log'), ransom: 'Ransomware', map: t('Sơ đồ mạng', 'Network map'), capture: t('Bắt gói', 'Packets'), wifi: 'Wi-Fi', tools: t('Chẩn đoán', 'Diagnose'), advisor: t('Trợ lý bảo mật', 'Security assistant'), online: t('Xem online', 'Online viewing'),
});
// --- Reports ----------------------------------------------------------------------

// The report each page offers first; any other can be chosen in the dialog.
const reportOf = { overview: 'all', flow: 'all', devices: 'devices', traffic: 'traffic', capture: 'capture', scope: 'audit', map: 'map', wifi: 'wifi', hub: 'hub', alerts: 'alerts', siem: 'siem', ransom: 'ransom', assess: 'assess', soc: 'soc', investigate: 'all' };
const saveBlob = (name, blob) => { const a = h('a', { href: URL.createObjectURL(blob), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); };
// target: an address for "incident", a case number for "case". notes: gives the dossier in Markdown.
async function reportDialog(module, target, notes) {
  let info;
  try { info = await read('report/modules'); } catch (error) { toast(error.message, true); return; }
  let format = store.get('report-format', 'pdf');
  if (format === 'md' && !notes) format = 'pdf';
  const what = h('select', h('option', { value: 'all' }, t('Tổng hợp mọi phần', 'All parts in one')), info.modules.map(m => h('option', { value: m.id }, words(m))));
  const organisation = h('input', { maxlength: '120', value: store.get('report-organisation', ''), placeholder: t('Tên công ty, phòng ban', 'Company or department') });
  const person = h('input', { maxlength: '120', value: store.get('report-person', '') || info.person });
  const days = h('select', [1, 7, 30].map(n => h('option', { value: String(n) }, n === 1 ? t('24 giờ', '24 hours') : t(`${n} ngày`, `${n} days`))));
  const period = h('label.field', t('Cảnh báo, lưu lượng, nhật ký trong', 'Alerts, traffic and log of the last'), days), explain = h('p.soft.small'), error = h('p.error', { role: 'alert' });
  const view = h('button', { type: 'button' }, t('Mở để xem', 'Open to read')), save = h('button.main', t('Lưu báo cáo', 'Save report'));
  const describe = () => {
    explain.textContent = { pdf: t('Để gửi và in.', 'To send and to print.'), html: t('Một file mở được bằng mọi trình duyệt.', 'One file that every browser opens.'), json: t('Đủ mọi dữ liệu, cho phần mềm khác đọc.', 'All the data, for other programs.'), csv: t('Mở bằng Excel: bảng dữ liệu của tính năng này, hoặc danh sách phát hiện.', 'For Excel: the data table of this feature, or the list of findings.'), md: t('Hồ sơ dạng văn bản và JSON, như các bản trước.', 'The dossier as text and JSON, as in earlier versions.') }[format];
    period.hidden = Boolean(target) || !['all', 'alerts', 'traffic', 'audit'].includes(what.value);
  };
  const values = kind => ({ module: target ? module : what.value, target: target || '', format: kind, lang, organisation: organisation.value.trim(), person: person.value.trim(), days: days.value });
  const keep = () => { store.set('report-format', format); store.set('report-organisation', organisation.value.trim()); if (person.value.trim() !== info.person) store.set('report-person', person.value.trim()); };
  const fetchReport = async kind => {
    const response = await fetch('/api/report?' + query(values(kind)));
    if (!response.ok) { const data = await response.json(); const refused = new Refused(say(data.error) || 'HTTP ' + response.status, data.error); refused.pdf = data.pdf; throw refused; }
    saveBlob((/filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '') || [, 'report.' + kind])[1], await response.blob());
  };
  what.value = target ? 'all' : module;
  days.value = '7';
  what.onchange = describe;
  // A new tab, so that its own print dialog can be used.
  view.onclick = () => { keep(); window.open('/api/report?' + query({ ...values('html'), show: 1 }), '_blank', 'noopener'); };
  openDialog(h('form', { onsubmit: async event => {
    event.preventDefault();
    error.textContent = '';
    save.disabled = true;
    save.textContent = t('Đang lập…', 'Preparing…');
    keep();
    try {
      if (format === 'md') await notes(); else await fetchReport(format);
      dialog.close();
      toast(t('Đã lưu báo cáo vào thư mục tải về.', 'The report is in your downloads folder.'));
    } catch (x) {
      error.textContent = x.pdf === false ? t('Máy này không tạo được PDF: cần Chrome, Edge, Chromium hoặc Brave, và Eye Horus không chạy bằng root. Hãy bấm "Mở để xem", rồi chọn In, Lưu thành PDF.', 'This computer cannot make a PDF: it needs Chrome, Edge, Chromium or Brave, and Eye Horus must not run as root. Press "Open to read", then choose Print, Save as PDF.') : x instanceof Refused ? x.message : t('Không kết nối được với Eye Horus.', 'Cannot reach Eye Horus.');
    } finally { save.disabled = false; save.textContent = t('Lưu báo cáo', 'Save report'); }
  } }, h('h2', target ? t(`Xuất báo cáo: ${target}`, `Export report: ${target}`) : t('Xuất báo cáo', 'Export report')),
  target ? null : h('label.field', t('Nội dung', 'Contents'), what),
  h('div', segments([['pdf', 'PDF'], ['html', 'HTML'], ['json', 'JSON'], ['csv', 'CSV'], ...(notes ? [['md', 'Markdown']] : [])], format, v => { format = v; describe(); }, t('Định dạng', 'Format')), explain),
  h('div.pair', h('label.field', t('Đơn vị (in trên bìa)', 'Organisation (on the cover)'), organisation), h('label.field', t('Người lập', 'Prepared by'), person)), period, error,
  h('div.actions.end', h('button', { type: 'button', onclick: () => dialog.close() }, t('Bỏ qua', 'Cancel')), view, save)));
  describe();
}

// Pages by function, in the order of the work.
const groups = () => [['', ['overview', 'flow']], [t('Thu thập', 'Collect'), ['devices', 'traffic', 'map', 'wifi', 'capture', 'tools', 'hub']], [t('Phát hiện', 'Detect'), ['alerts', 'siem', 'ransom']],
  [t('Đánh giá lỗ hổng', 'Assess'), ['scope', 'assess']], [t('Điều tra, phản ứng', 'Respond'), ['soc', 'investigate']], [t('Trợ lý, tư vấn', 'Advise'), ['advisor']], [t('Chia sẻ', 'Share'), ['online']]];
const ownPages = ['flow', 'soc', 'scope', 'assess', 'investigate', 'hub', 'siem', 'ransom', 'capture', 'tools', 'advisor', 'online'];
const frame = {};
function buildFrame() {
  document.documentElement.lang = lang;
  const eye = s('svg', { viewBox: '4 4 56 54', fill: 'none', 'stroke-width': 4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
    ...['M8 20Q30 6 56 19', 'M8 32Q30 14 52 30Q34 44 8 32Z', 'M27 41L25 56', 'M36 40Q40 54 50 53Q57 51 53 45'].map(d => s('path', { class: 'brow', d })),
    s('circle', { class: 'iris', cx: 31, cy: 30, r: 6.5 }));
  frame.brand = h('div.brand', eye, h('span', 'Eye Horus'));
  frame.count = h('span.count', { hidden: true });
  const link = id => h('a.nav', { href: '#' + id, 'data-id': id },
    s('svg', { viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: icons[id] })), names()[id], id === 'alerts' ? frame.count : null);
  const menu = groups().map(([title, ids]) => [title, ids.filter(id => !guest || !ownPages.includes(id)).map(link)]).filter(([, links]) => links.length);
  frame.links = menu.flatMap(([, links]) => links);
  const dark = document.documentElement.dataset.theme === 'dark';
  document.getElementById('side').replaceChildren(frame.brand, h('nav', { 'aria-label': t('Các trang', 'Pages') }, menu.map(([title, links]) => [title ? h('div.group', title) : null, links])), h('div.side-end',
    h('div.row', h('button', { onclick: () => { lang = lang === 'vi' ? 'en' : 'vi'; store.set('lang', lang); buildFrame(); paintFrame(); openPage(); } }, t('English', 'Tiếng Việt')),
      h('button', { onclick: () => { const next = dark ? 'light' : 'dark'; document.documentElement.dataset.theme = next; store.set('theme', next); buildFrame(); paintFrame(); Charts.redraw(); } }, dark ? t('Nền sáng', 'Light') : t('Nền tối', 'Dark'))),
    guest ? h('form', { method: 'post', action: '/logout' }, h('button', t('Thoát', 'Sign out'))) : h('button.risk', { onclick: () => confirmThen(t('Dừng Eye Horus? Việc giám sát sẽ ngừng, dữ liệu được lưu lại.', 'Stop Eye Horus? Monitoring ends and your data is saved.'), () => doing(null, async () => { stopped = true; await act('quit'); }), t('Dừng Eye Horus', 'Stop Eye Horus')) }, t('Dừng Eye Horus', 'Stop Eye Horus'))));
  frame.nav = document.querySelector('#side nav');
  frame.message = h('span.message', { role: 'status' });
  frame.watch = h('input', { type: 'checkbox', onchange: () => monitor(frame.watch.checked, state.interval) });
  frame.interval = h('select.own', { 'aria-label': t('Chu kỳ', 'Interval'), onchange: () => monitor(true, frame.interval.value) },
    [5, 15, 30, 60, 300].map(n => h('option', { value: String(n) }, n < 60 ? t(`mỗi ${n} giây`, `every ${n} s`) : t(`mỗi ${n / 60} phút`, `every ${n / 60} min`))));
  frame.probe = h('button.own', { onclick: () => doing(frame.probe, () => state.busy ? act('cancel') : act('probe')).then(() => refreshState()) });
  document.getElementById('bar').replaceChildren(frame.message, h('label.tick.own', frame.watch, t('Tự giám sát', 'Monitor')), frame.interval, frame.probe);
  markPage();
}
const monitor = (on, interval) => doing(frame.watch, () => act('monitor', { on: on ? 1 : 0, interval })).then(() => refreshState());
function paintFrame() {
  const active = state.alerts.filter(a => a.active).length;
  const watched = state.devices.filter(d => d.enabled);
  frame.brand.dataset.state = active || watched.some(d => d.health === 'down') ? 'bad' : watched.some(d => d.health === 'degraded') ? 'warn' : watched.some(d => d.health === 'online') ? 'good' : '';
  frame.count.hidden = !active;
  frame.count.textContent = active;
  if (guest) frame.message.textContent = t('Bạn đang xem online. Trang này chỉ để xem.', 'You are viewing online. This page is view only.');
  else if (!state.message.startsWith('Saved CSV')) frame.message.textContent = say(state.message);
  frame.watch.checked = state.monitoring;
  if (document.activeElement !== frame.interval) frame.interval.value = String(state.interval);
  frame.probe.textContent = state.busy ? t('Dừng', 'Stop') : t('Kiểm tra ngay', 'Check now');
  document.title = (active ? `(${active}) ` : '') + (names()[current()] || '') + ' - Eye Horus';
}
const current = () => pages[location.hash.slice(1)] && !(guest && ownPages.includes(location.hash.slice(1))) ? location.hash.slice(1) : 'overview';
const markPage = () => frame.links.forEach(a => a.dataset.id === current() ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
function openPage() {
  if (page && page.leave) page.leave();
  Charts.hideTip();
  const root = document.getElementById('page');
  root.replaceChildren();
  page = pages[current()](root) || {};
  if (!guest && reportOf[current()]) {
    let head = root.querySelector('.head h1');
    if (!head) { head = h('h1', names()[current()]); root.prepend(h('div.head', head)); }
    head.after(h('button.own', { onclick: () => reportDialog(reportOf[current()]) }, t('Xuất báo cáo', 'Export report')));
  }
  markPage();
  paintFrame();
  if (page.state) page.state();
  scrollTo(0, 0);
}

// --- Live traffic, used by two pages ----------------------------------------------

const ranges = () => [['60', t('1 phút', '1 min')], ['300', t('5 phút', '5 min')], ['900', t('15 phút', '15 min')], ['3600', t('1 giờ', '1 h')], ['86400', t('24 giờ', '24 h')], ['604800', t('7 ngày', '7 days')]];
let chosenInterface = store.get('interface', '');
function trafficView(height, detailed) {
  let seconds = store.get('range', '300'), timer = null, data = null, alive = true;
  const down = h('b'), up = h('b'), peak = h('b'), total = h('b');
  const pick = h('select', { 'aria-label': t('Card mạng', 'Interface'), onchange: () => { chosenInterface = pick.value; store.set('interface', chosenInterface); load(); } });
  const host = h('div'), host2 = h('div'), tableHost = h('div', { hidden: true });
  const view = h('section.panel',
    h('header', h('h2', t('Lưu lượng mạng', 'Network traffic')), pick, segments(ranges(), seconds, v => { seconds = v; store.set('range', v); load(); }, t('Khoảng thời gian', 'Time range'))),
    h('div.rates', h('div.rate', key(t('Tải xuống', 'Download'), '--s1'), down), h('div.rate', key(t('Tải lên', 'Upload'), '--s2'), up),
      h('div.rate.less', h('span.soft.small', t('Cao nhất trong khoảng này', 'Highest in this range')), peak), h('div.rate.less', h('span.soft.small', t('Từ khi mở Eye Horus', 'Since Eye Horus started')), total)),
    host, detailed ? h('div', h('div.keys', h('h2', t('Gói tin mỗi giây', 'Packets per second')), key(t('Nhận', 'Received'), '--s1'), key(t('Gửi', 'Sent'), '--s2'))) : null, detailed ? host2 : null,
    h('div', h('button.link', { onclick: e => { tableHost.hidden = !tableHost.hidden; e.target.textContent = tableHost.hidden ? t('Xem dạng bảng', 'Show as table') : t('Ẩn bảng', 'Hide table'); paint(); } }, t('Xem dạng bảng', 'Show as table'))), tableHost);
  const chart = new Charts.TimeChart(host, { height, mode: 'mirror', floor: 125, format: rateText, label: t('Biểu đồ tải xuống và tải lên theo thời gian', 'Download and upload over time') });
  const packets = detailed ? new Charts.TimeChart(host2, { height: 200, mode: 'mirror', floor: 1, format: v => digits(v, 1), label: t('Số gói mỗi giây', 'Packets per second') }) : null;
  const put = (node, [value, unit]) => node.replaceChildren(value, h('small', unit));
  function paint() {
    if (!data) return;
    const shown = data.interfaces.filter(i => i.rxSinceBoot + i.txSinceBoot > 0 || i.name === chosenInterface);
    const options = (shown.length ? shown : data.interfaces).map(i => [i.name, i.label]);
    if (document.activeElement !== pick && [...pick.options].map(o => o.value).join() !== options.map(o => o[0]).join()) pick.replaceChildren(...options.map(([v, text]) => h('option', { value: v }, text)));
    pick.value = chosenInterface;
    const now = data.interfaces.find(i => i.name === chosenInterface) || { rx: 0, tx: 0, rxTotal: 0, txTotal: 0 };
    put(down, bitRate(now.rx));
    put(up, bitRate(now.tx));
    const highest = Math.max(0, ...data.points.map(p => Math.max(p[1], p[2])));
    put(peak, bitRate(highest));
    total.textContent = sizeText(now.rxTotal + now.txTotal);
    const x = data.points.map(p => p[0]), long = Number(seconds) > 3600;
    const end = x.length ? x[x.length - 1] : Date.now(), range = [end - seconds * 1000, end];
    const wait = long ? t('Chưa có dữ liệu cho khoảng này. Eye Horus ghi một điểm mỗi phút khi đang chạy.', 'Nothing recorded for this range yet. Eye Horus stores one point per minute while it runs.') : t('Đang đo…', 'Measuring…');
    chart.o.gap = long ? Math.max(180000, seconds * 1000 / 600 * 2.5) : 10000;
    chart.set(x, [{ name: t('Tải xuống', 'Download'), color: '--s1', values: data.points.map(p => p[1]) }, { name: t('Tải lên', 'Upload'), color: '--s2', values: data.points.map(p => p[2]) }], range, wait);
    if (packets) packets.set(long ? [] : x, [{ name: t('Nhận', 'Received'), color: '--s1', values: data.points.map(p => p[3]) }, { name: t('Gửi', 'Sent'), color: '--s2', values: data.points.map(p => p[4]) }], range, long ? t('Số gói chỉ được giữ trong một giờ gần nhất.', 'Packet counts are kept for the last hour only.') : wait);
    if (!tableHost.hidden) {
      const box = table([t('Thời điểm', 'Time'), { num: t('Tải xuống', 'Download') }, { num: t('Tải lên', 'Upload') }], data.points.slice(-60).reverse().map(p => [Charts.full(p[0]), rateText(p[1]), rateText(p[2])]));
      box.classList.add('tall');
      tableHost.replaceChildren(box);
    }
  }
  async function load() {
    clearTimeout(timer);
    try {
      if (!chosenInterface || (data && !data.interfaces.some(i => i.name === chosenInterface))) {
        const list = (await read('traffic', { interface: '' })).interfaces;
        if (!list.some(i => i.name === chosenInterface)) {
          if (!network.main) await refreshNetwork();
          const busiest = [...list].sort((a, b) => b.rxSinceBoot + b.txSinceBoot - a.rxSinceBoot - a.txSinceBoot)[0];
          chosenInterface = list.some(i => i.name === network.main) ? network.main : busiest ? busiest.name : '';
        }
      }
      const asked = seconds;
      const next = await read('traffic', { interface: chosenInterface, seconds });
      if (!alive) return;
      if (asked === seconds) { data = next; paint(); if (view.onData) view.onData(data); }
    } catch { /* the bar on top says that the connection is gone */ }
    clearTimeout(timer);
    if (alive) timer = setTimeout(load, document.hidden ? 5000 : Number(seconds) > 3600 ? 20000 : beat);
  }
  load();
  view.leave = () => { alive = false; clearTimeout(timer); chart.destroy(); if (packets) packets.destroy(); };
  return view;
}

// --- Latency chart of several devices ----------------------------------------------

function latencySeries(devices) {
  const times = [...new Set(devices.flatMap(d => d.history.map(p => Math.round(Date.parse(p[0]) / 1000))))].filter(Number.isFinite).sort((a, b) => a - b);
  // One check round takes a few seconds: devices measured in it share a position.
  const x = [], slot = new Map();
  for (const time of times) { if (!x.length || time - x[x.length - 1] > 3) x.push(time); slot.set(time, x.length - 1); }
  return [x.map(v => v * 1000), devices.map((d, k) => {
    const values = x.map(() => undefined);
    for (const [iso, rtt] of d.history) { const i = slot.get(Math.round(Date.parse(iso) / 1000)); if (i !== undefined) values[i] = rtt; }
    return { name: d.name, color: '--s' + (k + 1), values };
  })];
}

// --- Overview ----------------------------------------------------------------------

pages.overview = root => {
  const live = trafficView(220);
  let cases = [], alive = true, timer = null;
  const summary = h('div.stack'), alerts = h('div'), host = h('div'), keys = h('div.keys'), list = h('div');
  const chart = new Charts.TimeChart(host, { height: 230, floor: 5, gap: 400000, format: ms, missing: t('mất gói', 'lost'), label: t('Độ trễ của từng thiết bị', 'Latency of each device') });
  root.append(h('div.wide', panel(t('Cần chú ý, gấp nhất trước', 'Needs attention, most urgent first'), null, list),
    panel(t('Tình trạng thiết bị', 'Device health'), h('a.button', { href: '#devices' }, t('Xem thiết bị', 'View devices')), summary)),
  live, h('div.wide', panel(t('Độ trễ ping', 'Ping latency'), null, keys, host),
    panel(t('Cảnh báo gần đây', 'Recent alerts'), h('a.button', { href: '#alerts' }, t('Xem tất cả', 'View all')), alerts)));
  // One list for both kinds of trouble: security cases, and devices that fail their checks.
  function paintTrouble() {
    const devices = state.devices.filter(d => d.enabled), failing = d => ['down', 'degraded', 'error'].includes(d.health) || d.services.some(v => v.status !== 'RESPONDING');
    const troubled = devices.filter(failing), rank = id => Object.keys(levels).indexOf(id);
    const rows = [...cases.filter(x => x.status !== 'closed' && x.status !== 'resolved' && !(x.verdict === 'outage' && troubled.some(d => d.ip === x.address))).map(x => {
      const proven = x.receipts.filter(r => r.proof).sort((a, b) => b.points - a.points)[0];
      return { level: x.severity, name: nameCell({ name: x.name, ip: x.address && x.address !== x.name ? x.address : '' }), what: caseTitle(x), proof: proven && proven.proof, next: t('Mở vụ', 'Open case'), open: () => { chosenCase = x.id; location.hash = 'soc'; } };
    }), ...troubled.map(d => {
      const alert = state.alerts.find(a => a.active && a.ip === d.ip), closed = d.services.filter(v => v.status !== 'RESPONDING');
      return { level: d.health === 'down' ? 'high' : 'medium', name: nameCell(d), what: healthText(d.health) + (closed.length ? t(`, cổng ${closed.map(v => v.port).join(', ')} không mở`, `, port ${closed.map(v => v.port).join(', ')} not open`) : ''),
        proof: { source: t('Eye Horus kiểm tra', 'Checked by Eye Horus'), at: Date.parse(alert ? alert.time : d.checked) / 1000 || 0, detail: [alert ? say(alert.message) : '', ...closed.map(v => t(`cổng ${v.port}: `, `port ${v.port}: `) + say(v.status).toLowerCase()), d.loss === null ? '' : t(`mất ${digits(d.loss, 0)}% gói`, `${digits(d.loss, 0)}% loss`)].filter(Boolean).join(', ') }, next: t('Xem máy', 'View device'), open: () => openDevice(d.id) };
    })].sort((a, b) => rank(b.level) - rank(a.level));
    list.replaceChildren(rows.length ? table([t('Mức', 'Level'), t('Máy', 'Device'), t('Vấn đề', 'Problem'), ''], rows.slice(0, 8).map(x => [levelBadge(x.level), x.name, h('div', h('div', x.what), proofLine(x.proof)), h('button', { onclick: x.open }, x.next)]))
      : empty(devices.some(d => d.health === 'online') ? t('Chưa thấy vấn đề nào: mọi máy đang giám sát đều trả lời, và không có vụ việc đang mở.', 'No problem seen: every monitored device answers, and no case is open.') : t('Chưa có kết quả kiểm tra.', 'No check results yet.')),
      rows.length > 8 ? h('p.soft', t(`Và ${rows.length - 8} mục khác ở trang `, `And ${rows.length - 8} more on the page `), h('a', { href: guest ? '#devices' : '#flow' }, guest ? names().devices : names().flow)) : '');
  }
  async function follow() {
    clearTimeout(timer);
    await read('soc').then(r => { cases = r.cases; if (alive) paintTrouble(); }).catch(() => {});
    if (alive) timer = setTimeout(follow, 15000);
  }
  if (!guest) follow();
  return {
    leave() { alive = false; clearTimeout(timer); live.leave(); chart.destroy(); },
    state() {
      const devices = state.devices.filter(d => d.enabled);
      const drawn = devices.slice(0, 6);
      const [x, series] = latencySeries(drawn);
      keys.replaceChildren(...drawn.map((d, i) => key(d.name, '--s' + (i + 1))), ...(devices.length > 6 ? [h('span.soft.small', t(`và ${devices.length - 6} thiết bị khác ở trang Thiết bị`, `and ${devices.length - 6} more on the Devices page`))] : []));
      chart.set(x, series, null, devices.length ? t('Chưa có lượt kiểm tra nào.', 'No check has run yet.') : t('Thêm thiết bị để theo dõi độ trễ.', 'Add a device to follow its latency.'));
      const groups = ['online', 'degraded', 'down', 'error', 'unknown', 'off'].map(id => [id, state.devices.filter(d => d.health === id).length]).filter(g => g[1]);
      const colors = { good: 'var(--good)', warn: 'var(--warn)', bad: 'var(--bad)', idle: 'var(--idle)' };
      const split = h('div.split', { role: 'img', 'aria-label': groups.map(g => `${healthText(g[0])}: ${g[1]}`).join(', ') }, groups.map(g => { const part = h('i', { color: colors[healths[g[0]][0]] }); part.style.flex = g[1]; return part; }));
      summary.replaceChildren(...(state.devices.length ? [split, h('ul.list', groups.map(g => h('li', healthBadge(g[0]), h('b', String(g[1])))),
        h('li', h('span.soft', t('Độ trễ trung bình', 'Mean latency')), h('b', ms(state.meanRtt))))] : [empty(t('Chưa có thiết bị nào. ', 'No devices yet. '), h('a', { href: '#devices' }, t('Thêm hoặc quét mạng', 'Add one or scan the network')))]));
      paintTrouble();
      const recent = state.alerts.slice(0, 6);
      alerts.replaceChildren(recent.length ? h('ul.list', recent.map(a => h('li', h('span', h(`span.state.${a.active ? 'bad' : 'good'}`, mark(a.active ? 'bad' : 'good'), deviceName(a.ip)), h('div.soft.small', say(a.message))), h('span.soft.small', when(a.time))))) : empty(t('Không có cảnh báo.', 'No alerts.')));
    },
  };
};

// --- Traffic -----------------------------------------------------------------------

const snmpVersion = () => h('select', { 'aria-label': t('Phiên bản SNMP', 'SNMP version') }, h('option', { value: '2c' }, 'SNMPv2c'), h('option', { value: '3' }, 'SNMPv3'));
async function snmpAccount(done) {
  const has = (await read('snmp')).account;
  const fields = [['NETMON_SNMP_COMMUNITY', t('Tên cộng đồng (v2c)', 'Community (v2c)')], ['NETMON_SNMP_USER', t('Người dùng (v3)', 'User (v3)')], ['NETMON_SNMP_AUTH', t('Mật khẩu xác thực (v3, SHA-256)', 'Authentication password (v3, SHA-256)')], ['NETMON_SNMP_PRIV', t('Mật khẩu mã hóa (v3, AES-128)', 'Privacy password (v3, AES-128)')]];
  const inputs = fields.map(([name]) => h('input', { type: 'password', autocomplete: 'off', placeholder: has[name] ? t('Đã lưu, để trống để giữ nguyên', 'Stored; leave empty to keep') : '' }));
  const error = h('p.error', { role: 'alert' }), save = h('button.main', { type: 'submit' }, t('Lưu', 'Save'));
  const send = values => doing(save, async () => { try { await act('snmp/account', values); } catch (e) { error.textContent = say(e.message); return; } dialog.close(); toast(t('Đã lưu.', 'Saved.')); if (done) done(); });
  openDialog(h('form.stack', { onsubmit: e => { e.preventDefault(); send(Object.fromEntries(fields.map(([name], i) => [name, inputs[i].value]))); } }, h('h2', t('Tài khoản SNMP', 'SNMP account')),
    h('p.soft', t('Dùng tài khoản chỉ đọc. Khóa lưu trên máy này, chỉ bạn đọc được. SNMPv2c gửi tên cộng đồng ở dạng đọc được, nên dùng SNMPv3 nếu thiết bị hỗ trợ.', 'Use a read-only account. It is stored on this computer for you only. SNMPv2c sends the community in clear text, so prefer SNMPv3.')),
    fields.map(([, text], i) => h('label.field', text, inputs[i])), error,
    h('div.actions.end', h('button.risk', { type: 'button', onclick: () => send({ forget: 1 }) }, t('Xóa tài khoản', 'Delete account')), h('button', { type: 'button', onclick: () => dialog.close() }, t('Thôi', 'Cancel')), save)));
}
function openPort(device, port) {
  let seconds = '86400', timer = null, alive = true;
  const host = h('div'), facts = h('p.soft'), pick = h('div');
  const spans = [['3600', t('1 giờ', '1 h')], ['86400', t('24 giờ', '24 h')], ['604800', t('7 ngày', '7 days')], ['2592000', t('30 ngày', '30 days')], ['7776000', t('90 ngày', '90 days')]];
  openDialog(h('div.stack', h('h2', `${device.name || device.address}, ${port.name}`), port.alias ? h('p.soft', port.alias) : null, pick, h('div.keys', key(t('Vào cổng', 'Into the port'), '--s1'), key(t('Ra khỏi cổng', 'Out of the port'), '--s2')), host, facts,
    h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Đóng', 'Close')))), () => { alive = false; clearTimeout(timer); chart.destroy(); });
  const chart = new Charts.TimeChart(host, { height: 260, mode: 'mirror', floor: 125, format: rateText, label: t('Lưu lượng của cổng theo thời gian', 'Traffic of the port over time') });
  const load = async () => {
    clearTimeout(timer);
    pick.replaceChildren(segments(spans, seconds, v => { seconds = v; load(); }, t('Khoảng thời gian', 'Time range')));
    const points = (await read('snmp', { device: device.address, port: port.name, seconds })).points;
    if (!alive) return;
    const end = Date.now(), total = k => points.reduce((sum, p, i) => sum + (i ? p[k] * Math.min((p[0] - points[i - 1][0]) / 1000, 3600) : 0), 0), top = k => Math.max(0, ...points.map(p => p[k]));
    chart.o.gap = Math.max(180000, seconds * 1000 / 600 * 2.5);
    chart.set(points.map(p => p[0]), [{ name: t('Vào', 'In'), color: '--s1', values: points.map(p => p[1]) }, { name: t('Ra', 'Out'), color: '--s2', values: points.map(p => p[2]) }], [end - seconds * 1000, end], t('Chưa có dữ liệu. Điểm đầu tiên hiện sau khoảng một phút.', 'No data yet. The first point appears after about a minute.'));
    facts.textContent = points.length ? t(`Cao nhất: vào ${rateText(top(1))}, ra ${rateText(top(2))}. Tổng khoảng ${sizeText(total(1))} vào, ${sizeText(total(2))} ra.`, `Peak: in ${rateText(top(1))}, out ${rateText(top(2))}. About ${sizeText(total(1))} in, ${sizeText(total(2))} out.`) : '';
    timer = setTimeout(() => load().catch(() => {}), 30000);
  };
  doing(null, load);
}
function snmpView() {
  let alive = true, timer = null;
  const where = h('input', { placeholder: '192.168.1.2', inputmode: 'decimal', 'aria-label': t('Địa chỉ thiết bị', 'Device address') }), version = snmpVersion(), list = h('div.stack');
  const add = h('button.main', { onclick: () => doing(add, async () => { await act('snmp/add', { target: where.value.trim(), version: version.value }); where.value = ''; await load(); }) }, t('Theo dõi', 'Follow'));
  async function load() {
    clearTimeout(timer);
    const data = await read('snmp');
    if (!alive) return;
    add.disabled = !data.built;
    list.replaceChildren(...data.devices.map(d => h('div.stack', h('div.head', h('h3', d.name || d.address), h('span.soft', d.address), d.cpu >= 0 && !d.error ? h('span.soft', `CPU ${digits(d.cpu, 0)}%`) : null, d.error ? h('span.state.bad', mark('bad'), h('span.wrap', say(d.error))) : null,
      h('button.risk', { onclick: () => confirmThen(t(`Ngừng theo dõi ${d.name || d.address}? Dữ liệu đã ghi vẫn giữ.`, `Stop following ${d.name || d.address}? Recorded data stays.`), () => doing(null, async () => { await act('snmp/remove', { address: d.address }); await load(); }), t('Ngừng', 'Stop')) }, t('Ngừng', 'Stop'))),
      d.ports.length ? table([t('Cổng', 'Port'), t('Trạng thái', 'State'), { num: t('Vào', 'In') }, { num: t('Ra', 'Out') }, { num: t('Băng thông', 'Used') }, { num: t('Lỗi', 'Errors') }], d.ports.map(p => [h('span', h('span.name', p.name), p.alias ? h('span.soft.small', p.alias) : null), h(`span.state.${p.up ? 'good' : 'idle'}`, mark(p.up ? 'good' : 'idle'), p.up ? t('Có kết nối', 'Connected') : t('Không có dây', 'No link')), rateText(p.rx), rateText(p.tx), p.speed ? digits(p.use, p.use < 10 ? 1 : 0) + '%' : '–', digits(p.errors, 0)]), i => ({ class: 'open', onclick: () => openPort(d, d.ports[i]) })) : h('p.soft', t('Đang đọc…', 'Reading…')))));
    if (!data.devices.length) list.replaceChildren(empty(t('Thêm switch, router hoặc máy chủ có bật SNMP để vẽ lưu lượng từng cổng, giữ 90 ngày.', 'Add a switch, router or server with SNMP on to chart each port, kept for 90 days.')));
    timer = setTimeout(() => load().catch(() => {}), 15000);
  }
  const view = panel(t('Thiết bị mạng (SNMP)', 'Network devices (SNMP)'), h('button', { onclick: () => doing(null, () => snmpAccount()) }, t('Tài khoản SNMP', 'SNMP account')), h('div.form', h('label.field', t('Địa chỉ', 'Address'), where), version, add), list);
  doing(null, load);
  view.leave = () => { alive = false; clearTimeout(timer); };
  return view;
}

pages.traffic = root => {
  const live = trafficView(340, true), list = h('div');
  root.append(h('div.head', h('h1', t('Lưu lượng', 'Traffic'))), live, panel(t('Mọi card mạng của máy này', 'All interfaces of this computer'), null, list));
  const snmp = guest ? null : snmpView();
  if (snmp) root.append(snmp);
  live.onData = data => {
    const rows = [...data.interfaces].sort((a, b) => b.rxSinceBoot + b.txSinceBoot - a.rxSinceBoot - a.txSinceBoot);
    list.replaceChildren(table([t('Card mạng', 'Interface'), { num: t('Tải xuống', 'Download') }, { num: t('Tải lên', 'Upload') }, { num: t('Đã nhận', 'Received') }, { num: t('Đã gửi', 'Sent') }, { num: t('Lỗi', 'Errors') }],
      rows.map(i => [h('span.name', i.label), rateText(i.rx), rateText(i.tx), sizeText(i.rxSinceBoot), sizeText(i.txSinceBoot), digits(i.errors, 0)])),
    h('p.soft.small', t('Đã nhận và đã gửi tính từ khi card mạng được bật. Số liệu là của riêng máy này, không phải của cả mạng.', 'Received and sent count from when the interface came up. They belong to this computer, not to the whole network.')));
  };
  return { leave() { live.leave(); if (snmp) snmp.leave(); } };
};

// --- Devices -----------------------------------------------------------------------

const nameCell = d => h('span', h('span.name', d.name), h('span.soft.small', d.ip));
const commonPorts = '21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 587, 631, 993, 1433, 1883, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 9100';

function editDevice(device) {
  const d = device || { id: '', name: '', ip: '', ports: [], notes: '', enabled: true };
  const name = h('input', { required: true, maxlength: '100', value: d.name }), ip = h('input', { required: true, inputmode: 'decimal', placeholder: '192.168.1.10', value: d.ip });
  const ports = h('input', { placeholder: '22, 80, 443', value: d.ports.join(', ') }), notes = h('input', { maxlength: '500', value: d.notes });
  const enabled = h('input', { type: 'checkbox', checked: d.enabled }), error = h('p.error', { role: 'alert' });
  const find = h('button', { type: 'button', onclick: () => doing(find, async () => {
    find.textContent = t('Đang tìm…', 'Looking…');
    try {
      const open = (await act('tool', { kind: 'ports', target: ip.value, ports: commonPorts })).ports.filter(p => p.status === 'RESPONDING').map(p => p.port);
      if (open.length) ports.value = open.join(', ');
      error.textContent = open.length ? '' : t('Không thấy cổng phổ biến nào mở.', 'No common port is open.');
    } catch (e) { error.textContent = e.message; } finally { find.textContent = t('Tìm cổng đang mở', 'Find open ports'); }
  }) }, t('Tìm cổng đang mở', 'Find open ports'));
  const save = h('button.main', t('Lưu thiết bị', 'Save device'));
  openDialog(h('form', { onsubmit: async e => {
    e.preventDefault();
    save.disabled = true;
    try {
      await act('device', { id: d.id, name: name.value.trim(), ip: ip.value.trim(), ports: ports.value, notes: notes.value, enabled: enabled.checked ? 1 : 0 });
      dialog.close();
      toast(t('Đã lưu thiết bị.', 'Device saved.'));
      refreshState();
    } catch (x) { error.textContent = x.message; } finally { save.disabled = false; }
  } }, h('h2', device ? t('Sửa thiết bị', 'Edit device') : t('Thêm thiết bị', 'Add device')),
  h('div.pair', h('label.field', t('Tên', 'Name'), name), h('label.field', t('Địa chỉ IPv4', 'IPv4 address'), ip)),
  h('div.form', h('label.field.grow', t('Cổng TCP cần theo dõi (không bắt buộc)', 'TCP ports to watch (optional)'), ports), find),
  h('label.field', t('Ghi chú', 'Notes'), notes), h('label.tick', enabled, t('Giám sát thiết bị này', 'Monitor this device')), error,
  h('div.actions.end', h('button', { type: 'button', onclick: () => dialog.close() }, t('Bỏ qua', 'Cancel')), save)));
}
const keep = (d, change) => act('device', Object.assign({ id: d.id, name: d.name, ip: d.ip, ports: d.ports.join(','), notes: d.notes, enabled: d.enabled ? 1 : 0 }, change));
const removeDevices = ids => confirmThen(ids.length === 1 ? t('Xóa thiết bị này khỏi danh sách?', 'Remove this device from the list?') : t(`Xóa ${ids.length} thiết bị khỏi danh sách?`, `Remove ${ids.length} devices from the list?`),
  () => doing(null, async () => { await act('device/delete', { ids: ids.join(',') }); toast(t('Đã xóa.', 'Removed.')); refreshState(); }), t('Xóa', 'Remove'));

function openDevice(id) {
  const facts = h('div'), host = h('div'), services = h('div'), title = h('div.head'), sli = h('div');
  const chart = new Charts.TimeChart(host, { height: 200, floor: 5, gap: 400000, format: ms, missing: t('mất gói', 'lost'), label: t('Độ trễ theo thời gian', 'Latency over time') });
  function paint() {
    const d = state.devices.find(x => x.id === id);
    if (!d) { dialog.close(); return; }
    title.replaceChildren(h('h1', d.name), healthBadge(d.health));
    facts.replaceChildren(h('p.soft', d.ip + (d.notes ? ', ' + d.notes : '')), h('dl.facts', [[t('Độ trễ', 'Latency'), ms(d.rtt)], [t('Trung bình', 'Mean'), ms(d.mean)], ['P95', ms(d.p95)], ['Jitter', ms(d.jitter)], [t('Mất gói', 'Loss'), d.loss === null ? '–' : digits(d.loss, 1) + '%'], [t('Thấy lần cuối', 'Last seen'), d.seen ? when(d.seen) : '–']].map(([a, b]) => h('div', h('dt', a), h('dd', b)))));
    const [x, series] = latencySeries([d]);
    chart.set(x, series, null, t('Chưa có lượt kiểm tra nào.', 'No check has run yet.'));
    services.replaceChildren(d.services.length ? table([t('Cổng', 'Port'), t('Kết quả', 'Result'), { num: t('Thời gian kết nối', 'Connect time') }, ''], d.services.map(v => [String(v.port), h(`span.state.${v.status === 'RESPONDING' ? 'good' : v.status === 'ERROR' ? 'idle' : 'bad'}`, mark(v.status === 'RESPONDING' ? 'good' : v.status === 'ERROR' ? 'idle' : 'bad'), v.status === 'RESPONDING' ? t('Mở', 'Open') : say(v.status)), ms(v.rtt),
      state.journal ? h('button', { onclick: e => doing(e.target, async () => { const r = await read('history', { target: d.ip, port: v.port }); sli.replaceChildren(h('h2', t(`Lịch sử 30 ngày, cổng ${v.port}`, `30-day history, port ${v.port}`)), h('pre', r.lines.join('\n'))); }) }, t('Lịch sử', 'History')) : ''])) : h('p.soft', t('Chưa theo dõi cổng nào. Bấm Sửa để thêm.', 'No ports watched. Choose Edit to add some.')));
  }
  openDialog(h('div.stack', title, facts, host, services, sli, h('div.actions',
    h('button.own', { onclick: () => editDevice(state.devices.find(d => d.id === id)) }, t('Sửa', 'Edit')),
    h('button.own', { onclick: e => doing(e.target, async () => { const d = state.devices.find(x => x.id === id); await keep(d, { enabled: d.enabled ? 0 : 1 }); await refreshState(); }) }, t('Bật hoặc tắt giám sát', 'Pause or resume')),
    h('button.own', { onclick: () => { const d = state.devices.find(x => x.id === id); dialog.close(); toolTarget = d.ip; location.hash = 'tools'; } }, t('Chẩn đoán', 'Diagnose')),
    h('button.risk.own', { onclick: () => removeDevices([id]) }, t('Xóa', 'Remove')), h('button', { onclick: () => dialog.close() }, t('Đóng', 'Close')))), () => { open = null; chart.destroy(); });
  let open = paint;
  paint();
  const watch = setInterval(() => open ? paint() : clearInterval(watch), 2000);
}
async function scanDialog() {
  await doing(null, refreshNetwork);
  const scopes = network.interfaces.filter(i => i.scan);
  const pick = h('select', scopes.map(i => h('option', { value: i.cidr }, `${i.cidr} (${state.platform === 'windows' ? i.ip : i.name}, ${i.hosts} ${t('địa chỉ', 'addresses')})`)));
  if (network.scope) pick.value = network.scope;
  const go = h('button.main', { onclick: () => doing(go, () => inScope(async () => { await act('discover', { cidr: pick.value }); dialog.close(); toast(t('Đang quét. Máy trả lời sẽ được thêm vào danh sách.', 'Scanning. Computers that answer are added to the list.')); refreshState(); })) }, t('Quét mạng', 'Scan network'));
  openDialog(h('div.stack', h('h2', t('Quét mạng nội bộ', 'Scan the local network')), scopes.length ? [h('p.soft', t('Gửi một ping tới từng địa chỉ trong mạng. Chỉ quét mạng của bạn hoặc mạng bạn được phép kiểm tra.', 'Sends one ping to each address. Scan only your own network or one you may examine.')), h('label.field', t('Mạng', 'Network'), pick)]
    : h('p', t('Không thấy mạng nội bộ nào có thể quét (tối đa 1024 địa chỉ).', 'No local network that can be scanned (at most 1024 addresses).')),
  h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Bỏ qua', 'Cancel')), scopes.length ? go : null)));
}
pages.devices = root => {
  let search = '', only = 'all', sort = 'ip', turn = 1;
  const selected = new Set(), list = h('div');
  const removal = h('button.risk', { hidden: true, onclick: () => removeDevices([...selected]) });
  const find = h('input', { type: 'search', placeholder: t('Tìm tên, địa chỉ, cổng, ghi chú', 'Find name, address, port, notes'), 'aria-label': t('Tìm thiết bị', 'Find a device'), oninput: () => { search = find.value.toLowerCase(); paint(); } });
  const rank = { down: 0, error: 1, degraded: 2, online: 3, unknown: 4, off: 5 };
  const order = { name: (a, b) => a.name.localeCompare(b.name), ip: (a, b) => byIp(a.ip, b.ip), health: (a, b) => rank[a.health] - rank[b.health], rtt: (a, b) => (a.rtt ?? 1e9) - (b.rtt ?? 1e9), loss: (a, b) => (a.loss ?? -1) - (b.loss ?? -1) };
  const head = (id, text, num) => h(num ? 'th.num' : 'th', { 'aria-sort': sort === id ? (turn > 0 ? 'ascending' : 'descending') : null }, h('button', { onclick: () => { turn = sort === id ? -turn : 1; sort = id; paint(); } }, text + (sort === id ? (turn > 0 ? ' ▲' : ' ▼') : '')));
  function paint() {
    for (const id of selected) if (!state.devices.some(d => d.id === id)) selected.delete(id);
    const shown = state.devices.filter(d => (only === 'all' || (only === 'trouble' ? ['down', 'degraded', 'error'].includes(d.health) : d.health === only)) && (!search || [d.name, d.ip, d.notes, d.ports.join(' ')].join(' ').toLowerCase().includes(search))).sort((a, b) => order[sort](a, b) * turn);
    removal.hidden = !selected.size;
    removal.textContent = t(`Xóa ${selected.size} đã chọn`, `Remove ${selected.size} selected`);
    const all = h('input', { type: 'checkbox', 'aria-label': t('Chọn tất cả', 'Select all'), checked: shown.length > 0 && shown.every(d => selected.has(d.id)), onchange: () => { shown.forEach(d => all.checked ? selected.add(d.id) : selected.delete(d.id)); paint(); } });
    list.replaceChildren(shown.length ? table([h('th.own', all), head('ip', t('Thiết bị', 'Device')), head('health', t('Trạng thái', 'State')), head('rtt', t('Độ trễ', 'Latency'), true), h('th', t('Gần đây', 'Recent')), head('loss', t('Mất gói', 'Loss'), true), h('th', t('Cổng', 'Ports')), h('th', '')],
      shown.map(d => [h('td.own', { onclick: e => e.stopPropagation() }, h('input', { type: 'checkbox', checked: selected.has(d.id), 'aria-label': t('Chọn ', 'Select ') + d.name, onchange: e => { e.target.checked ? selected.add(d.id) : selected.delete(d.id); paint(); } })),
        nameCell(d), healthBadge(d.health), h('td.num', ms(d.rtt)), h('td', { title: t('Các lượt ping gần nhất; vạch đỏ là mất gói', 'Latest pings; a red bar is a lost one') }, Charts.spark(d.history.slice(-40).map(p => p[1]))), h('td.num', d.loss === null ? '–' : digits(d.loss, 0) + '%'),
        h('div.chips', d.services.length ? d.services.map(serviceChip) : d.ports.map(p => h('span.chip.idle', mark('idle'), String(p)))), h('td.num', h('button', { onclick: e => { e.stopPropagation(); openDevice(d.id); } }, t('Chi tiết', 'Details')))]), i => ({ class: 'open', onclick: () => openDevice(shown[i].id) }))
      : empty(state.devices.length ? t('Không có thiết bị nào khớp bộ lọc.', 'No device matches the filter.') : t('Danh sách trống. Bấm Quét mạng để tìm máy trong mạng, hoặc Thêm thiết bị để nhập tay.', 'The list is empty. Scan the network to find computers, or add a device by hand.')));
  }
  root.append(h('div.head', h('h1', t('Thiết bị', 'Devices')), removal, h('button.own', { onclick: scanDialog }, t('Quét mạng', 'Scan network')), h('button.main.own', { onclick: () => editDevice() }, t('Thêm thiết bị', 'Add device'))),
    panel(null, null, h('div.form', h('div.grow', find), segments([['all', t('Tất cả', 'All')], ['online', healthText('online')], ['trouble', t('Có vấn đề', 'Trouble')], ['off', healthText('off')]], only, v => { only = v; paint(); }, t('Lọc', 'Filter'))), list));
  return { state: paint };
};

// --- Alerts ------------------------------------------------------------------------

pages.alerts = root => {
  let only = 'all';
  const list = h('div');
  const notify = h('input', { type: 'checkbox', checked: store.get('notify', '0') === '1' && 'Notification' in window && Notification.permission === 'granted', onchange: async () => {
    if (notify.checked && 'Notification' in window && await Notification.requestPermission() !== 'granted') { notify.checked = false; toast(t('Trình duyệt đang chặn thông báo cho trang này.', 'The browser blocks notifications for this page.'), true); }
    store.set('notify', notify.checked ? '1' : '0');
  } });
  const clear = h('button.own', { onclick: () => doing(clear, async () => { await act('alerts/clear'); refreshState(); }) }, t('Xóa cảnh báo đã xong', 'Clear resolved'));
  const paint = () => {
    const shown = state.alerts.filter(a => only === 'all' || a.active);
    clear.disabled = !state.alerts.some(a => !a.active);
    list.replaceChildren(shown.length ? table([t('Trạng thái', 'State'), t('Thiết bị', 'Device'), t('Nội dung', 'What happened'), t('Thời điểm', 'Time')], shown.map(a => [h(`span.state.${a.active ? 'bad' : 'good'}`, mark(a.active ? 'bad' : 'good'), a.active ? t('Đang xảy ra', 'Open') : t('Đã hồi phục', 'Resolved')), h('span', h('span.name', deviceName(a.ip)), h('span.soft.small', a.ip)), say(a.message), when(a.time)]))
      : empty(t('Không có cảnh báo. Eye Horus báo khi một thiết bị mất phản hồi, hoặc trễ trên 200 ms, ba lần liên tiếp.', 'No alerts. Eye Horus warns when a device misses three checks in a row, or stays above 200 ms.')));
  };
  root.append(h('div.head', h('h1', t('Cảnh báo', 'Alerts')), clear),
    panel(null, null, h('div.form', segments([['all', t('Tất cả', 'All')], ['active', t('Đang xảy ra', 'Open')]], only, v => { only = v; paint(); }, t('Lọc', 'Filter')), h('label.tick', notify, t('Hiện thông báo trên màn hình', 'Show desktop notifications'))), list));
  return { state: paint };
};

// --- Linked view: devices, weaknesses and alerts of every connected system --------------

const levels = { info: ['good', 'Bình thường', 'Normal'], low: ['idle', 'Thấp', 'Low'], medium: ['warn', 'Trung bình', 'Medium'], high: ['bad', 'Cao', 'High'], critical: ['bad', 'Nghiêm trọng', 'Critical'] };
const levelBadge = id => h(`span.state.${levels[id][0]}`, mark(levels[id][0]), t(levels[id][1], levels[id][2]));
const assetStates = { up: ['good', 'Đang chạy', 'Up'], down: ['bad', 'Không trả lời', 'Down'], unknown: ['idle', 'Chưa rõ', 'Unknown'] };
const assetState = id => h(`span.state.${assetStates[id][0]}`, mark(assetStates[id][0]), t(assetStates[id][1], assetStates[id][2]));
const sourceNames = { 'eye-horus': 'Eye Horus', zabbix: 'Zabbix', prometheus: 'Prometheus', checkmk: 'Checkmk', opmanager: 'OpManager', elastic: 'Wazuh / Elastic', aisoc: 'AiSOC', siem: 'SIEM', ransomware: 'Ransomware', snmp: 'SNMP', arp: 'ARP', lldp: 'LLDP' };
const sourceName = id => sourceNames[id] || (id === 'scan' ? t('Quét lỗ hổng', 'Weakness scan') : id === 'alert' ? t('Cảnh báo', 'Alert') : id);
const assetName = a => a.name && a.name !== a.address ? a.name : a.address || a.id;

function connectSystem(system, done) {
  const inputs = system.fields.map(f => h('input', { type: f.secret ? 'password' : 'text', value: f.value, autocomplete: 'off', spellcheck: false, placeholder: f.secret && f.set ? t('Đã lưu, để trống để giữ nguyên', 'Stored; leave empty to keep') : f.example }));
  const error = h('p.error', { role: 'alert' });
  const save = h('button.main', { type: 'submit' }, t('Thử và lưu', 'Test and save'));
  const form = h('form', { onsubmit: async e => {
    e.preventDefault();
    error.textContent = '';
    save.disabled = true;
    try {
      await act('hub/connect', Object.assign({ system: system.id }, Object.fromEntries(system.fields.map((f, i) => [f.name, inputs[i].value.trim()]))));
      dialog.close();
      toast(t(`Đã nối ${system.title}.`, `${system.title} is connected.`));
      done();
    } catch (problem) { error.textContent = say(problem.message); }
    save.disabled = false;
  } }, h('h2', t(`Nối ${system.title}`, `Connect ${system.title}`)),
    h('p.soft', t('Eye Horus chỉ đọc, không sửa gì bên đó. Hãy dùng tài khoản chỉ có quyền đọc.', 'Eye Horus only reads and changes nothing there. Use an account that can only read.')),
    system.fields.map((f, i) => h('label.field', (lang === 'vi' ? f.labelVi : f.labelEn), inputs[i])), error,
    h('div.actions.end', h('button', { type: 'button', onclick: () => dialog.close() }, t('Thôi', 'Cancel')), save));
  openDialog(form);
  inputs[0].focus();
}

function sendToAisoc(done) {
  const box = h('div.stack', h('p.soft', t('Đang gom cảnh báo…', 'Collecting alerts…')));
  openDialog(h('div.stack', h('h2', t('Gửi cảnh báo của Eye Horus sang AiSOC', 'Send Eye Horus alerts to AiSOC')), box));
  doing(null, async () => {
    const plan = await act('hub/aisoc/preview', { lang });
    const go = h('button.main', { disabled: !plan.count, onclick: () => doing(go, async () => {
      try { const r = await act('hub/aisoc/send'); dialog.close(); toast(t(`AiSOC đã nhận ${r.sent} cảnh báo.`, `AiSOC accepted ${r.sent} alerts.`)); done(); }
      catch (e) { box.append(h('p.error', say(e.message))); }
    }) }, t('Gửi', 'Send'));
    box.replaceChildren(h('p.note', t('Những dòng dưới đây, gồm địa chỉ nội bộ, sẽ được gửi sang AiSOC. Khóa cần thêm quyền alerts:write. Gửi lại cùng nội dung không tạo cảnh báo trùng.', 'The lines below, with local addresses, will be sent to AiSOC. The key also needs the scope alerts:write. Sending the same again adds no duplicate.')),
      h('pre', plan.lines.join('\n')), h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Thôi', 'Cancel')), go));
  });
}

function openAsset(asset, assets, done) {
  const named = id => { const other = assets.find(a => a.id === id); return other ? assetName(other) : id; };
  const go = id => h('button.link', { onclick: () => { const other = assets.find(a => a.id === id); if (other) openAsset(other, assets, done); } }, named(id));
  const fact = (name, value) => value ? h('div', h('dt', name), h('dd', value)) : null;
  const field = (name, value) => h('input', { value, maxlength: 200, 'aria-label': name });
  const owner = field(t('Người phụ trách', 'Owner'), asset.owner), place = field(t('Vị trí', 'Location'), asset.location), role = field(t('Vai trò', 'Role'), asset.role);
  const importance = h('select', [[0, t('Bình thường', 'Normal')], [1, t('Quan trọng', 'Important')], [2, t('Sống còn', 'Critical')]].map(([v, text]) => h('option', { value: String(v) }, text)));
  importance.value = String(asset.importance);
  const keepNote = h('button', { onclick: () => doing(keepNote, async () => { await act('hub/note', { asset: asset.id, owner: owner.value, location: place.value, role: role.value, importance: importance.value }); toast(t('Đã lưu.', 'Saved.')); done(); }) }, t('Lưu', 'Save'));
  const steps = h('div');
  const investigate = h('button.main', { onclick: () => doing(investigate, async () => {
    const r = (await read('advisor', { trace: asset.address })).case;
    steps.replaceChildren(h('h3', t('Các bước nên làm', 'What to do')), h('ol.steps', r.steps.map(x => h('li', h('b', lang === 'vi' ? x.phaseVi : x.phaseEn), ': ', lang === 'vi' ? x.textVi : x.textEn, x.command ? copyLine(x.command) : null))));
  }) }, t('Hướng dẫn xử lý', 'How to handle it'));
  const scan = h('button', { onclick: () => confirmThen(t(`Quét lỗ hổng của ${asset.address}? Chỉ quét máy bạn được phép kiểm tra. Có thể mất vài phút.`, `Scan ${asset.address} for weaknesses? Only scan machines you may test. It can take minutes.`), () => doing(scan, async () => { const r = await act('asm/scan', { target: asset.address }); toast(t(`Thấy ${r.services} cổng mở, ${r.findings} lỗ hổng.`, `Found ${r.services} open ports, ${r.findings} weaknesses.`)); done(); }), t('Quét', 'Scan')) }, t('Quét lỗ hổng', 'Scan for weaknesses'));
  const add = h('button', { onclick: () => doing(add, async () => { await act('device', { name: assetName(asset), ip: asset.address, ports: asset.ports.map(p => p.port).slice(0, 100).join(','), notes: '', enabled: 1 }); dialog.close(); toast(t('Đã thêm vào danh sách giám sát.', 'Now monitored by Eye Horus.')); done(); }) }, t('Đưa vào giám sát', 'Monitor it'));
  openDialog(h('div.stack',
    h('div.head', h('h2', assetName(asset)), assetState(asset.state), h('span', t('Rủi ro', 'Risk'), ' ', h('b', String(asset.risk)), ' ', levelBadge(asset.level))),
    asset.reasons.length ? reasonList(asset.reasons) : h('p.soft', t('Chưa thấy vấn đề nào trong những gì đã đọc được.', 'No problem in what was read.')),
    asset.cause ? h('p.note', t('Nguyên nhân gốc: ', 'Root cause: '), go(asset.cause)) : null,
    h('dl.facts.plain', fact('IPv4', asset.address), fact('MAC', asset.mac), fact(t('Hãng', 'Vendor'), asset.vendor), fact(t('Loại', 'Type'), asset.group),
      fact(t('Nối qua', 'Connected through'), asset.upstream ? go(asset.upstream) : ''),
      Object.entries(asset.metrics).map(([name, v]) => fact({ cpu: 'CPU', memory: 'RAM', disk: t('Ổ đĩa', 'Disk') }[name] || name, digits(v, 0) + '%'))),
    h('div.chips', Object.entries(asset.views).map(([id, v]) => h(`span.chip.${assetStates[v][0]}`, mark(assetStates[v][0]), sourceName(id))), asset.missing.map(id => h('span.chip', t('Chưa có trong ', 'Not in ') + sourceName(id)))),
    asset.affected.length ? h('p', t('Kéo theo: ', 'Cut off behind it: '), asset.affected.map((id, i) => [i ? ', ' : '', go(id)])) : null,
    asset.problems.length ? [h('h3', t('Cảnh báo đang mở', 'Open alerts')), table([t('Nguồn', 'From'), t('Mức', 'Level'), t('Nội dung', 'Alert'), t('Từ lúc', 'Since')], asset.problems.map(p => [sourceName(p.source), levelBadge(p.severity), h('span', lang === 'vi' && p.textVi ? p.textVi : say(p.text), p.detail ? h('span.soft.small.more', lang === 'vi' ? p.detailVi || p.detail : p.detail) : null, p.evidence ? h('div.proof', p.evidence.split(' | ').map(x => h('code', x))) : null), p.since ? Charts.full(p.since * 1000) : '–']))] : null,
    asset.findings.length ? [h('h3', t('Lỗ hổng và dịch vụ tìm thấy', 'Weaknesses and services found')), table([t('Mức', 'Level'), t('Lỗ hổng', 'Weakness'), t('Cổng', 'Port'), t('Cách sửa', 'Fix')], asset.findings.slice(0, 50).map(f => [levelBadge(f.severity), h('div', h('div', f.name, f.cves.length ? h('span.soft.small', ' ' + f.cves.join(', ')) : null), proofLine(f.proof)), f.ports.join(', ') || '–', f.solution || '–']))] : null,
    asset.ports.length ? h('div.chips', h('span.soft', t('Cổng mở:', 'Open ports:')), asset.ports.map(p => h(`span.chip.${p.risky ? 'warn' : 'idle'}`, { title: p.proof ? [p.proof.source, p.proof.at ? Charts.full(p.proof.at * 1000) : '', p.proof.detail].filter(Boolean).join(', ') : '' }, mark(p.risky ? 'warn' : 'idle'), String(p.port)))) : null,
    h('details', h('summary', t('Thông tin tài sản', 'Asset details')), h('div.inside', h('div.pair', h('label.field', t('Người phụ trách', 'Owner'), owner), h('label.field', t('Vị trí', 'Location'), place), h('label.field', t('Vai trò', 'Role'), role), h('label.field', t('Mức quan trọng', 'Importance'), importance)), h('div.actions', keepNote))),
    steps,
    h('div.actions.end', asset.address && !asset.managed && !asset.self ? add : null, asset.address ? scan : null, asset.address ? investigate : null, h('button', { onclick: () => dialog.close() }, t('Đóng', 'Close')))));
}

// --- Workflow: the five functions and what to do next ---------------------------------

const words = x => lang === 'vi' ? x.vi : x.en;
let chosenCase = '';
const monitorAsset = (button, name, address, done) => doing(button, async () => { await act('device', { name, ip: address, ports: '', notes: '', enabled: 1 }); toast(t('Đã thêm vào danh sách giám sát.', 'Now monitored by Eye Horus.')); await done(); });
const scanAsset = (button, address, done) => confirmThen(t(`Quét lỗ hổng của ${address}? Chỉ quét máy bạn được phép kiểm tra. Có thể mất vài phút.`, `Scan ${address} for weaknesses? Only scan machines you may test. It can take minutes.`), () => doing(button, async () => { const r = await act('asm/scan', { target: address }); toast(t(`Thấy ${r.services} cổng mở, ${r.findings} lỗ hổng.`, `Found ${r.services} open ports, ${r.findings} weaknesses.`)); await done(); }), t('Quét', 'Scan'));

pages.flow = root => {
  let data = null, only = 'all', alive = true, timer = null;
  const stages = h('ol.stages'), filter = h('div'), list = h('div'), broken = h('div'), about = h('span');
  const marks = { on: ['good', t('đang dùng', 'in use')], off: ['idle', t('chưa bật', 'off')], failing: ['bad', t('đang lỗi', 'failing')] };
  const next = task => {
    const button = (text, run, main) => { const b = h('button' + (main ? '.main' : ''), { onclick: () => run(b) }, text); return b; };
    if (task.action === 'case') return button(t('Mở vụ', 'Open case'), () => { chosenCase = task.case; location.hash = 'soc'; }, true);
    if (task.action === 'scan') return button(t('Quét', 'Scan'), b => scanAsset(b, task.address, load));
    if (task.action === 'monitor') return button(t('Đưa vào giám sát', 'Monitor it'), b => monitorAsset(b, task.name, task.address, load));
    return button(t('Xem cách sửa', 'How to fix'), b => doing(b, async () => { const hub = await read('hub'), asset = hub.assets.find(a => a.id === task.asset); if (asset) openAsset(asset, hub.assets, load); }));
  };
  function paint() {
    stages.replaceChildren(...data.stages.map((x, i) => h('li', h('b', `${i + 1}. ${words(x)}`), x.waiting ? t(`, ${x.waiting} việc chờ`, `, ${x.waiting} waiting`) : '',
      h('ul', x.parts.map(p => h('li', h(`span.state.${marks[p.state][0]}`, { title: marks[p.state][1] }, mark(marks[p.state][0])), h('a', { href: '#' + p.page }, words(p)), p.state === 'on' ? null : h('span.soft.small', ' ' + marks[p.state][1])))))));
    const parts = data.stages.flatMap(x => x.parts), failing = parts.filter(p => p.state === 'failing');
    about.textContent = t(`Phần nào đang chạy: ${parts.filter(p => p.state === 'on').length} trong ${parts.length}`, `What is running: ${parts.filter(p => p.state === 'on').length} of ${parts.length}`);
    broken.replaceChildren(...(failing.length ? [h('p.note.bad', t('Đang lỗi, nên danh sách có thể thiếu: ', 'Failing, so the list may miss something: '), failing.map((p, i) => [i ? ', ' : '', h('a', { href: '#' + p.page }, words(p))]))] : []));
    const count = id => data.tasks.filter(x => x.stage === id).length;
    filter.replaceChildren(segments([['all', `${t('Tất cả', 'All')} ${data.tasks.length}`], ...data.stages.filter(x => count(x.id)).map(x => [x.id, `${words(x)} ${count(x.id)}`])], only, v => { only = v; paint(); }, t('Lọc', 'Filter')));
    const rows = data.tasks.filter(x => only === 'all' || x.stage === only), stage = id => data.stages.find(x => x.id === id);
    list.replaceChildren(rows.length ? table([t('Mức', 'Level'), t('Máy', 'Device'), t('Vấn đề và việc cần làm', 'Problem and what to do'), t('Nhóm', 'Function'), ''],
      rows.slice(0, 200).map(x => [levelBadge(x.severity), h('span', h('span.name', x.name), x.address && x.address !== x.name ? h('span.soft.small', x.address) : null), h('div', h('div', words(x)), proofLine(x.proof)), words(stage(x.stage)), next(x)])) : empty(t('Không có việc nào cần làm.', 'Nothing to do.')));
  }
  async function load() { const r = await read('flow'); if (!alive) return; data = r; if (only !== 'all' && !data.tasks.some(x => x.stage === only)) only = 'all'; paint(); }
  async function follow() { clearTimeout(timer); if (!dialog.open) await load().catch(() => {}); if (alive) timer = setTimeout(follow, 15000); }
  root.append(h('div.head', h('h1', t('Quy trình', 'Workflow'))), broken, panel(t('Việc cần làm tiếp, gấp nhất trước', 'What to do next, most urgent first'), null, filter, list),
    panel(null, null, h('details.fold', h('summary', about), stages)));
  doing(null, load).then(() => { timer = setTimeout(follow, 15000); });
  return { leave() { alive = false; clearTimeout(timer); } };
};

// --- Cases: the security operations desk ----------------------------------------------

const caseStates = { new: ['bad', 'Mới', 'New'], investigating: ['warn', 'Đang điều tra', 'Investigating'], contained: ['warn', 'Đã cô lập', 'Contained'], resolved: ['good', 'Đã xử lý', 'Resolved'], closed: ['idle', 'Đã đóng', 'Closed'] };
const caseVerdicts = { attack: ['bad', 'Nhiều khả năng là tấn công', 'Most likely an attack'], unsure: ['warn', 'Cần người xem', 'A person has to look'], weak: ['idle', 'Dấu hiệu yếu', 'Weak signs'], outage: ['idle', 'Sự cố vận hành', 'Outage'] };
const stateBadge = ([kind, vi, en]) => h(`span.state.${kind}`, mark(kind), t(vi, en));
const saveText = (name, text, type) => { const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };
// What a case is about, in one line: its worst alert, security first.
const caseTitle = x => { const first = x.alerts.slice().sort((a, b) => b.security - a.security || Object.keys(levels).indexOf(b.severity) - Object.keys(levels).indexOf(a.severity))[0]; return first ? words(first) : x.name; };
pages.soc = root => {
  const at = seconds => Charts.full(seconds * 1000);
  let data = null, only = 'open', alive = true, timer = null, shownCase = '', writing = false;
  const shownPhases = new Map();
  const body = h('div.stack');
  const title = caseTitle;
  const device = x => h('span', h('span.name', x.name), x.address && x.address !== x.name ? h('span.soft.small', x.address) : null);
  const change = (button, path, values) => doing(button, async () => { await act('soc/' + path, values); await load(true); });
  function paintList() {
    const open = x => x.status !== 'closed', rows = data.cases.filter(x => only === 'all' || (only === 'open') === open(x));
    body.replaceChildren(panel(null, null, h('div.form', segments([['open', `${t('Đang mở', 'Open')} ${data.cases.filter(open).length}`], ['closed', `${t('Đã đóng', 'Closed')} ${data.cases.filter(x => !open(x)).length}`], ['all', t('Tất cả', 'All')]], only, v => { only = v; paint(); }, t('Lọc', 'Filter'))),
      rows.length ? table([t('Vụ', 'Case'), t('Mức', 'Level'), t('Thiết bị', 'Device'), t('Chuyện gì', 'What'), t('Nhận định', 'Verdict'), t('Trạng thái', 'State'), t('Cập nhật', 'Updated')],
        rows.map(x => [h('b.num', x.id), levelBadge(x.severity), device(x), h('span.wrap', title(x)), h('span', stateBadge(caseVerdicts[x.verdict]), x.verdict === 'outage' ? null : h('span.soft.small', ` ${x.confidence}/100`)), stateBadge(caseStates[x.status]), at(x.updated)]),
        i => ({ class: 'open', onclick: () => { chosenCase = rows[i].id; paint(); scrollTo(0, 0); } })) : empty(only === 'open' ? t('Không có vụ nào đang mở. Eye Horus tự mở vụ khi một máy có cảnh báo an ninh từ mức trung bình, hoặc ngừng trả lời.', 'No open case. Eye Horus opens one when a device has a security alert of medium level or worse, or stops answering.') : t('Chưa có vụ nào.', 'No case yet.'))));
  }
  function paintCase(x) {
    const who = { 'eye-horus': 'Eye Horus', user: t('Bạn', 'You'), ai: 'AI' };
    const move = status => {
      const again = status === 'investigating' && ['resolved', 'closed'].includes(x.status);
      const label = again ? t('Mở lại', 'Open again') : { investigating: t('Bắt đầu điều tra', 'Start to investigate'), contained: t('Đã cô lập máy', 'Device is contained'), resolved: t('Đã xử lý xong', 'Resolved'), closed: t('Đóng vụ', 'Close case') }[status];
      const button = h('button' + (status === x.next[0] ? '.main' : ''), { onclick: () => {
        if (!again) { change(button, 'move', { id: x.id, status, reason: '' }); return; }
        const why = h('input', { maxlength: 500 });
        const go = h('button.main', { onclick: () => change(go, 'move', { id: x.id, status, reason: why.value.trim() }).then(() => { if (why.value.trim()) dialog.close(); }) }, label);
        openDialog(h('div.stack', h('h2', t(`Mở lại ${x.id}`, `Open ${x.id} again`)), h('label.field', t('Vì sao?', 'Why?'), why), h('div.actions.end', h('button', { onclick: () => dialog.close() }, t('Thôi', 'Cancel')), go)));
      } }, label);
      return button;
    };
    const steps = h('div'), note = h('textarea', { rows: 2, maxlength: 2000, 'aria-label': t('Ghi chú', 'Note'), oninput: () => { writing = !!note.value; } });
    const report = h('button', { onclick: () => reportDialog('case', x.id, async () => saveText(`${x.id}.md`, words(await read('soc/report', { id: x.id })), 'text/markdown')) }, t('Xuất hồ sơ vụ', 'Export case report'));
    const ai = h('button', { onclick: () => change(ai, 'ai', { id: x.id, lang }) }, x.opinion ? t('Hỏi lại AI', 'Ask the AI again') : t('Hỏi AI về vụ này', 'Ask the AI about this case'));
    const keep = h('button', { onclick: () => change(keep, 'note', { id: x.id, text: note.value.trim() }).then(() => { writing = false; }) }, t('Lưu ghi chú', 'Save note'));
    body.replaceChildren(h('div', h('button.link', { onclick: () => { chosenCase = ''; paint(); } }, t('← Mọi vụ việc', '← All cases'))),
      panel(`${x.id}: ${title(x)}`, h('div.actions', x.next.map(move), report),
        h('div.head.facts-row', h('b', x.name), x.address && x.address !== x.name ? h('span.soft.small', x.address) : null, levelBadge(x.severity), stateBadge(caseStates[x.status]), h('span.soft.small', t(`Mở lúc ${at(x.opened)}`, `Opened ${at(x.opened)}`))),
        h('h3', t('Nhận định: ', 'Verdict: '), stateBadge(caseVerdicts[x.verdict]), x.verdict === 'outage' ? null : ` ${x.confidence}/100`),
        reasonList(x.receipts),
        fold(t('Cách tính điểm', 'How it is scored') + (x.techniques.length ? t(' và bước tấn công (MITRE ATT&CK)', ' and steps of the attack (MITRE ATT&CK)') : ''), h('p.soft', t('Điểm là tổng các số + ở trên, không do AI chấm. Từ 60: nhiều khả năng là tấn công. Từ 25: cần người xem.', 'The score is the sum of the + numbers above, not from an AI. From 60: most likely an attack. From 25: a person has to look.')),
          x.techniques.length ? h('div.chips', x.techniques.map(y => h('span.chip', `${y.id} ${y.name}`, words(y) ? h('span.soft', ` · ${words(y)}`) : null))) : null)),
      panel(t('Việc cần làm, bạn là người chạy', 'What to do; you run it'), x.address ? (b => (b.onclick = () => scanAsset(b, x.address, () => load(true)), b))(h('button', t('Quét lỗ hổng', 'Scan for weaknesses'))) : null, steps),
      panel(t('Cảnh báo đã gộp', 'Joined alerts'), null, table([t('Nguồn', 'From'), t('Mức', 'Level'), t('Nội dung', 'Alert'), t('Từ lúc', 'Since'), t('Còn không', 'Still open')], x.alerts.map(a => [sourceName(a.source), levelBadge(a.severity), h('div', h('span.wrap', words(a)), a.evidence ? h('div.proof', a.evidence.split(' | ').map(x => h('code', x))) : null), at(a.since), a.active ? t('Còn', 'Yes') : t('Đã hết', 'Ended')]))),
      panel(t('Ý kiến của AI', 'Opinion of the AI'), ai, x.opinion ? h('p.wrap.pre', x.opinion) : h('p.soft', t('AI chỉ nhận các câu nhận định ở trên, không nhận dòng nhật ký, địa chỉ hay tên máy. Eye Horus kiểm tra lại và chỉ ra chi tiết AI tự nghĩ ra.', 'The AI gets only the statements above, without log lines, addresses or device names. Eye Horus checks the answer and points out details the AI made up.')),
        x.doubts.length ? h('p.note.bad', t('Không có trong bằng chứng, đừng tin ngay: ', 'Not in the evidence, do not rely on it: ') + x.doubts.join(', ')) : null),
      panel(t('Diễn biến', 'History'), null, h('div.form', h('div.grow', note), keep), h('ul.history', x.history.slice().reverse().map(e => h('li', h('span.soft.small', at(e.time)), h('b', who[e.who] || e.who), h('span.wrap', words(e)))))));
    if (!x.address) steps.replaceChildren(h('p.soft', t('Chưa biết địa chỉ của máy này nên chưa có bước cụ thể.', 'The address of this device is not known, so there are no exact steps yet.')));
    else read('advisor', { trace: x.address }).then(r => {
      const phases = [], view = s => {
        const state = x.steps[s.textEn], set = value => event => change(event.target, 'step', { id: x.id, vi: s.textVi, en: s.textEn, state: value });
        return h(`li${state ? '.over' : ''}`, lang === 'vi' ? s.textVi : s.textEn, s.command && !state ? copyLine(s.command) : null, s.undo && !state ? [h('span.soft.small', t('Hoàn tác:', 'Undo:')), copyLine(s.undo)] : null,
          h('div.actions', state ? [h('span.soft.small', state === 'done' ? t('Đã làm', 'Done') : t('Bỏ qua', 'Skipped')), h('button.link', { onclick: set('') }, t('Làm lại', 'Undo'))] : [h('button', { onclick: set('done') }, t('Đã làm', 'Done')), h('button', { onclick: set('skipped') }, t('Bỏ qua', 'Skip'))]));
      };
      for (const s of r.case.steps) { if (!phases.length || phases[phases.length - 1].vi !== s.phaseVi) phases.push({ vi: s.phaseVi, en: s.phaseEn, steps: [] }); phases[phases.length - 1].steps.push(s); }
      const left = p => p.steps.filter(s => !x.steps[s.textEn]).length, now = phases.find(left);
      steps.replaceChildren(...phases.map((p, n) => {
        const id = x.id + p.vi, node = fold(`${n + 1}. ${words(p)} ` + (left(p) ? t(`(còn ${left(p)} việc)`, `(${left(p)} left)`) : t('(xong)', '(done)')), h('ol.steps', p.steps.map(view)));
        node.open = shownPhases.has(id) ? shownPhases.get(id) : p === now;
        node.firstChild.addEventListener('click', () => shownPhases.set(id, !node.open));
        return node;
      }));
    }).catch(e => steps.replaceChildren(h('p.error', say(e.message))));
  }
  function paint() { const x = data.cases.find(y => y.id === chosenCase); shownCase = x ? JSON.stringify(x) : ''; if (x) paintCase(x); else paintList(); }
  async function load(force) {
    const r = await read('soc');
    if (!alive) return;
    data = r;
    const x = data.cases.find(y => y.id === chosenCase);
    // An open case is redrawn only when it changed, so nobody loses what they read or write.
    if (force || !x || (!writing && JSON.stringify(x) !== shownCase)) paint();
  }
  async function follow() { clearTimeout(timer); if (!dialog.open) await load().catch(() => {}); if (alive) timer = setTimeout(follow, 15000); }
  root.append(h('div.head', h('h1', t('Vụ việc', 'Cases'))), body);
  doing(null, load).then(() => { timer = setTimeout(follow, 15000); });
  return { leave() { alive = false; chosenCase = ''; clearTimeout(timer); } };
};

pages.hub = root => {
  let data = null, only = 'all', search = '', alive = true, timer = null;
  const systems = h('div.stack'), linked = h('span'), list = h('div'), total = h('div'), extra = h('div.stack');
  const find = h('input', { type: 'search', placeholder: t('Tìm tên, địa chỉ, CVE', 'Find a name, address, CVE'), 'aria-label': t('Tìm', 'Find'), oninput: () => { search = find.value.toLowerCase(); paint(); } });
  const again = h('button', { onclick: () => doing(again, async () => { await act('hub/refresh'); await load(); }) }, t('Đọc lại ngay', 'Read again'));
  const filter = h('div');
  const shown = {
    all: () => true, risk: a => a.risk >= 20, down: a => a.state === 'down' && !a.cause,
    unknown: a => !a.managed && !a.self && !['zabbix', 'prometheus', 'checkmk', 'opmanager'].some(s => a.sources.includes(s)) && a.address,
    gap: a => a.missing.length > 0,
  };
  function paint() {
    if (!data) return;
    const count = id => data.assets.filter(shown[id]).length;
    filter.replaceChildren(segments([['all', `${t('Tất cả', 'All')} ${count('all')}`], ['risk', `${t('Rủi ro', 'At risk')} ${count('risk')}`], ['down', `${t('Hỏng trước', 'Root faults')} ${count('down')}`], ['unknown', `${t('Máy lạ', 'Unlisted')} ${count('unknown')}`], ['gap', `${t('Thiếu giám sát', 'Not covered')} ${count('gap')}`]], only, v => { only = v; paint(); }, t('Lọc', 'Filter')));
    const rows = data.assets.filter(shown[only]).filter(a => !search || [a.name, a.address, a.mac, a.vendor, a.owner, a.role, ...a.findings.flatMap(f => [f.name, ...f.cves]), ...a.problems.map(p => p.text)].join(' ').toLowerCase().includes(search));
    list.replaceChildren(rows.length ? table([t('Rủi ro', 'Risk'), t('Máy', 'Device'), t('Trạng thái', 'State'), t('Vì sao', 'Why'), { num: t('Lỗ hổng', 'Weaknesses') }, { num: t('Cảnh báo', 'Alerts') }, t('Biết từ', 'Known from')],
      rows.slice(0, 300).map(a => [h('span.risk', h('b', String(a.risk)), ' ', levelBadge(a.level)), h('span', h('span.name', assetName(a)), a.address === assetName(a) ? null : h('span.soft.small', a.address)), assetState(a.state), a.reasons.length ? h('div', words(a.reasons[0]), a.reasons.length > 1 ? h('span.soft.small', t(` và ${a.reasons.length - 1} lý do nữa`, ` and ${a.reasons.length - 1} more`)) : null, proofLine(a.reasons[0].proof)) : '–', String(a.findings.filter(f => f.severity !== 'info').length), String(a.problems.length), h('div.chips', a.sources.map(s => h('span.chip', sourceName(s))))]),
      i => ({ class: 'open', onclick: () => openAsset(rows[i], data.assets, load) })) : empty(t('Không có thiết bị nào khớp.', 'No device matches.')));
  }
  function paintSystems() {
    systems.replaceChildren(...data.systems.map(x => {
      const r = x.reading, state = !x.connected ? ['idle', t('Chưa nối', 'Not connected')] : !r ? ['idle', t('Đang đọc…', 'Reading…')] : r.error ? ['bad', say(r.error)] : ['good', x.id === 'elastic' ? t(`${r.problems} cảnh báo trong 24 giờ`, `${r.problems} alerts in 24 hours`) : x.id === 'aisoc' ? t(`${r.problems} cảnh báo và vụ việc đang mở`, `${r.problems} open alerts and cases`) : t(`${r.hosts} thiết bị, ${r.problems} cảnh báo`, `${r.hosts} devices, ${r.problems} alerts`)];
      return h('div.linked', h('b', x.title), h(`span.state.${state[0]}`, mark(state[0]), h('span.wrap', state[1])), h('span.soft.small', lang === 'vi' ? x.roleVi : x.roleEn), h('div.actions', x.id === 'aisoc' && x.connected ? h('button', { onclick: () => sendToAisoc(load) }, t('Gửi cảnh báo', 'Send alerts')) : null, h('button', { onclick: () => connectSystem(x, load), disabled: !data.built }, x.connected ? t('Sửa', 'Edit') : t('Nối', 'Connect')), x.connected ? h('button.risk', { onclick: () => confirmThen(t(`Ngắt ${x.title} và xóa khóa đã lưu?`, `Disconnect ${x.title} and delete its stored key?`), () => doing(null, async () => { await act('hub/disconnect', { system: x.id }); await load(); }), t('Ngắt', 'Disconnect')) }, t('Ngắt', 'Disconnect')) : null));
    }));
    const joined = data.systems.filter(x => x.connected), failed = joined.filter(x => x.reading && x.reading.error);
    linked.textContent = t(`Hệ thống đã nối: ${joined.length} trong ${data.systems.length}`, `Connected systems: ${joined.length} of ${data.systems.length}`);
    const on = h('input', { type: 'checkbox', checked: data.metrics, onchange: () => doing(on, async () => { await act('hub/metrics', { on: on.checked ? 1 : 0 }); }).then(load) });
    extra.replaceChildren(...failed.map(x => h('p.note.bad', t(`Không đọc được ${x.title}, nên danh sách dưới đây có thể thiếu: `, `${x.title} cannot be read, so the list below may miss something: `), say(x.reading.error))), ...(data.built ? [] : [h('p.note.bad', t('Bản này được build khi máy chưa có libcurl nên chưa nối được hệ nào. Cài libcurl4-openssl-dev rồi build lại.', 'This build has no libcurl, so it cannot connect. Install libcurl4-openssl-dev and build again.'))]));
    total.replaceChildren(h('label.tick', on, t('Cho Prometheus, Zabbix và Checkmk đọc số liệu của Eye Horus', 'Let Prometheus, Zabbix and Checkmk read the metrics of Eye Horus')), data.metrics ? copyLine(data.metricsUrl) : '', data.metricsProblem ? h('p.error', data.metricsProblem) : '');
  }
  async function load() { const r = await read('hub'); if (!alive) return; data = r; paintSystems(); paint(); }
  async function follow() { clearTimeout(timer); if (!dialog.open) await load().catch(() => {}); if (alive) timer = setTimeout(follow, 20000); }
  root.append(h('div.head', h('h1', t('Liên kết', 'Linked view')), again), extra,
    panel(t('Mọi máy, rủi ro cao trước', 'Every device, highest risk first'), null, h('div.form', filter, h('div.grow', find)), list),
    panel(null, null, h('details.fold', h('summary', linked), systems), fold(t('Chia sẻ số liệu', 'Share metrics'), total)));
  doing(null, load).then(() => { timer = setTimeout(follow, 5000); });
  return { leave() { alive = false; clearTimeout(timer); } };
};

// --- Security log ------------------------------------------------------------------

pages.siem = root => {
  const at = seconds => Charts.full(seconds * 1000);
  let data = null, only = 'all', search = '', alive = true, timer = null;
  const kinds = { failed: ['warn', t('Sai mật khẩu', 'Failed login')], login: ['good', t('Đăng nhập', 'Login')], blocked: ['idle', t('Bị tường lửa chặn', 'Blocked')], intrusion: ['bad', t('IDS báo', 'IDS alert')], sudo: ['warn', t('Sai quyền quản trị', 'Failed sudo')], account: ['warn', t('Tài khoản mới', 'New account')], web: ['warn', t('Yêu cầu web đáng ngờ', 'Suspicious web request')], ai: ['idle', t('Gọi dịch vụ AI', 'AI service call')], upload: ['idle', t('Gửi ra internet', 'Sent to the internet')] };
  const ruleNames = { bruteforce: t('Dò mật khẩu (lần sai trong 5 phút)', 'Password guessing (failures in 5 minutes)'), slowguess: t('Dò mật khẩu chậm (lần sai trong 1 giờ)', 'Slow guessing (failures in 1 hour)'), spray: t('Một nguồn thử nhiều máy (số máy)', 'One source, several devices (devices)'), portscan: t('Dò cổng (cổng trong 1 phút)', 'Port scan (ports in 1 minute)'), slowscan: t('Dò cổng chậm (cổng trong 1 giờ)', 'Slow port scan (ports in 1 hour)'), webscan: t('Dò trang web (yêu cầu trong 1 phút)', 'Web scan (requests in 1 minute)'), techniques: t('Nhiều kiểu tấn công (số kiểu)', 'Several attacks (kinds)'), automated: t('Tốc độ máy (thao tác trong 1 phút)', 'Machine speed (actions in 1 minute)'), ai: t('Gọi dịch vụ AI (lần trong 10 phút)', 'AI service calls (in 10 minutes)'), egress: t('Gửi ra internet (MB trong 1 giờ)', 'Sent to the internet (MB in 1 hour)'), intrusion: t('IDS báo', 'IDS alert'), sudo: t('Sai quyền quản trị', 'Failed sudo'), account: t('Tài khoản mới', 'New account'), exposed: t('Có thể lộ tệp', 'Maybe exposed file'), login: t('Đăng nhập từ nơi lạ', 'Login from a new place'), aiservice: t('Dịch vụ AI đã dùng', 'AI service used') };
  const typing = box => box.contains(document.activeElement) && /^(INPUT|SELECT)$/.test(document.activeElement.tagName);
  const ruleName = id => (ruleNames[id] || id).replace(/ \(.*/, '');
  const learnBox = h('div.stack'), tuneBox = h('div.stack'), exceptBox = h('div.stack'), unsure = h('div'), receiving = h('span');
  const status = h('div.stack'), attacks = h('div.stack'), filter = h('div'), list = h('div'), machine = h('div.stack'), feeds = h('ul.feeds'), permits = h('div'), others = h('div.stack'), automatic = h('div.stack');
  const find = h('input', { type: 'search', placeholder: t('Tìm máy, địa chỉ, người dùng', 'Find a device, address, user'), 'aria-label': t('Tìm', 'Find'), oninput: () => { search = find.value.toLowerCase(); paint(); } });
  const forward = h('input', { placeholder: '192.168.1.20:514', autocomplete: 'off', spellcheck: false });
  const set = (button, on, to) => doing(button, async () => { await act('siem/set', { on: on ? 1 : 0, forward: to }); await load(); });
  const own = () => (network.interfaces.find(i => !i.ip.startsWith('127.')) || {}).ip || t('<IP máy này>', '<IP of this computer>');
  const keep = h('button', { onclick: () => set(keep, data.on, forward.value.trim()).then(() => toast(t('Đã lưu.', 'Saved.'))) }, t('Lưu', 'Save'));
  function paint() {
    if (!data) return;
    const counts = {};
    for (const e of data.events) counts[e.kind] = (counts[e.kind] || 0) + 1;
    filter.replaceChildren(segments([['all', `${t('Tất cả', 'All')} ${data.events.length}`], ...Object.keys(kinds).filter(k => counts[k]).map(k => [k, `${kinds[k][1]} ${counts[k]}`])], only, v => { only = v; paint(); }, t('Lọc', 'Filter')));
    const rows = data.events.filter(e => (only === 'all' || e.kind === only) && (!search || [e.host, e.address, e.source, e.user, e.text].join(' ').toLowerCase().includes(search)));
    list.replaceChildren(rows.length ? table([t('Lúc', 'Time'), t('Loại', 'Kind'), t('Trên máy', 'Device'), t('Từ', 'From'), t('Người dùng', 'User'), { num: t('Số lần', 'Times') }, t('Nội dung', 'Text')],
      rows.slice(0, 200).map(e => [at(e.time), h(`span.state.${kinds[e.kind][0]}`, mark(kinds[e.kind][0]), kinds[e.kind][1]), h('span', h('span.name', e.host || e.address), e.host ? h('span.soft.small', e.address) : null), e.source || '–', e.user || '–', String(e.count), h('span.small.wrap', e.text)])) : empty(data.on ? t('Chưa có sự kiện nào.', 'No event yet.') : t('Bật nhận nhật ký để bắt đầu.', 'Turn on the log to begin.')));
  }
  function paintState() {
    const on = h('input', { type: 'checkbox', checked: data.on, onchange: () => set(on, on.checked, data.forward).then(load) });
    receiving.replaceChildren(h('label.tick', on, t('Nhận nhật ký', 'Receive logs')));
    status.replaceChildren(...[data.problem ? h('p.error', say(data.problem)) : null,
      data.on ? null : h('p.note', t('Nhận nhật ký đang tắt nên chưa thấy được tấn công nào. Khi bật, Eye Horus đọc nhật ký đăng nhập và tường lửa của máy này, và mở cổng UDP 5514 cho các máy trong mạng nội bộ.', 'The log is off, so no attack can be seen. When on, Eye Horus reads the login and firewall log of this computer, and opens UDP port 5514 for devices of the local network.')),
      data.on && data.dropped ? h('p.soft', t(`Đã bỏ ${data.dropped} dòng đến quá nhanh hoặc từ ngoài mạng.`, `Dropped ${data.dropped} lines that came too fast or from outside.`)) : null].filter(Boolean));
    const post = (event, name, values) => doing(event.target, async () => { await act(name, values); await load(); });
    const incident = x => h('article.incident', h('div.head', levelBadge(x.severity), h('b', lang === 'vi' ? x.vi : x.en), h('span.acts', x.keys ? h('button', { title: t('Việc này là bình thường trong mạng của bạn. Chỉ báo lại khi nhiều hơn hẳn.', 'This is normal in your network. Reported again only when there is much more.'), onclick: event => confirmThen(t('Coi việc này là bình thường? Chỉ bấm khi bạn biết chắc ai làm và vì sao. Có thể xóa lại ở phần Học nền.', 'Treat this as normal? Only if you know who does it and why. You can take it back under Baseline.'), () => post(event, 'siem/normal', { id: x.id }), t('Bình thường', 'Normal')) }, t('Bình thường', 'Normal')) : '', h('button', { onclick: event => doing(event.target, async () => { await act('siem/close', { id: x.id }); await load(); }) }, t('Đã xử lý', 'Handled')), x.rule === 'ai' || x.rule === 'egress' ? h('button', { onclick: event => doing(event.target, async () => { await act('siem/allow', { rule: x.rule, address: x.address, on: 1 }); await load(); }) }, t('Cho phép', 'Allow')) : '')),
      h('p.soft', [x.host && x.host !== x.address ? `${x.host} (${x.address})` : x.address, `${at(x.first)}${x.last !== x.first ? ' – ' + at(x.last) : ''}`, t(`tin cậy ${x.confidence}%`, `confidence ${x.confidence}%`) + (x.whyVi ? ` (${lang === 'vi' ? x.whyVi : x.whyEn})` : '')].filter(Boolean).join(', ')),
      logLines(x.lines), h('p', h('b', t('Làm gì tiếp: ', 'What to do: ')), lang === 'vi' ? x.adviceVi : x.adviceEn),
      (parts => parts.length ? h('details', { 'data-id': x.id }, h('summary', t(`${parts.length} cảnh báo khác của cùng nguồn này`, `${parts.length} more alerts about this source`)), parts.map(incident)) : '')(data.incidents.filter(o => o.parent === x.id)));
    // A strong alert is never hidden below a weak one: the weak list has whole groups only.
    const heads = data.incidents.filter(x => !x.parent), strong = x => x.sure || data.incidents.some(o => o.parent === x.id && o.sure);
    const clear = heads.filter(strong), weak = heads.filter(x => !strong(x));
    repaint(attacks, ...(clear.length ? clear.map(incident) : [empty(data.on ? t(`Không thấy tấn công nào trong nhật ký đã nhận (${data.journal ? 'nhật ký máy này, ' : ''}${data.received} dòng từ máy khác).`, `No attack in the logs received (${data.journal ? 'log of this computer, ' : ''}${data.received} lines from other devices).`) : t('Không có cuộc tấn công nào đang mở.', 'No open attack.'))]));
    repaint(unsure, weak.length ? h('details', h('summary', t(`${weak.length} cảnh báo ít chắc chắn`, `${weak.length} less certain alerts`)), h('div.stack', h('p.soft', t('Dưới mức tin cậy bạn chọn, nên không tính vào rủi ro, vụ việc và không gửi đi.', 'Below the confidence you chose, so they do not count as risk, make no case and are not sent on.')), weak.map(incident))) : '');
    paintBaseline(post);
    const feed = (id, name, why) => h('li', h(`span.state.${data.feeds[id] ? 'good' : 'idle'}`, mark(data.feeds[id] ? 'good' : 'idle'), name), ' ', h('span.soft.small', data.feeds[id] ? t(`Dòng gần nhất lúc ${at(data.feeds[id])}`, `Last line at ${at(data.feeds[id])}`) : why));
    feeds.replaceChildren(feed('login', t('Đăng nhập', 'Logins'), t('SSH, sudo của máy này hoặc máy gửi tới.', 'SSH and sudo of this computer or of devices that send.')), feed('firewall', t('Tường lửa', 'Firewall'), t('Cần để thấy dò cổng: sudo ufw logging on.', 'Needed to see port scans: sudo ufw logging on.')),
        feed('web', t('Máy chủ web', 'Web server'), t('Cần để thấy dò trang web và tệp bị lộ.', 'Needed to see web scans and exposed files.')), feed('dns', t('DNS hoặc proxy', 'DNS or proxy'), t('Cần để thấy máy nào gọi dịch vụ AI.', 'Needed to see which device calls AI services.')), feed('ids', 'Suricata', t('Cần để thấy khai thác lỗ hổng và dữ liệu gửi ra ngoài.', 'Needed to see exploits and data sent out.')));
    permits.replaceChildren(data.allowed.length ? h('div.stack', h('b', t('Máy được phép', 'Allowed devices')), ...data.allowed.map(key => { const [rule, address] = key.split('|'); return h('div.head', h('span', `${address}, ${rule === 'ai' ? t('dùng dịch vụ AI', 'uses AI services') : t('gửi nhiều dữ liệu ra ngoài', 'sends much data out')}`), h('button', { onclick: event => doing(event.target, async () => { await act('siem/allow', { rule, address, on: 0 }); await load(); }) }, t('Bỏ phép', 'Remove'))); })) : '');
    if (!machine.firstChild) machine.replaceChildren(feeds, h('div.stack',
      h('details', h('summary', t('Gửi nhật ký web, DNS và Suricata tới Eye Horus', 'Send web, DNS and Suricata logs to Eye Horus')), h('div.stack',
        h('p', t('nginx, thêm vào khối server rồi tải lại nginx:', 'nginx, add to the server block and reload nginx:')), copyLine(`access_log syslog:server=${own()}:${data.port},tag=nginx combined;`),
        h('p', t('Pi-hole hoặc dnsmasq, trên máy đó (cần rsyslog):', 'Pi-hole or dnsmasq, on that device (needs rsyslog):')), copyLine(`printf 'module(load="imfile")\\ninput(type="imfile" File="/var/log/pihole/pihole.log" Tag="dnsmasq:" Facility="local7")\\nlocal7.* @${own()}:${data.port}\\n' | sudo tee /etc/rsyslog.d/91-eye-horus-dns.conf && sudo systemctl restart rsyslog`),
        h('p', t('Suricata, trong suricata.yaml: bật eve-log với filetype: syslog và các loại alert, tls, flow, rồi để rsyslog chuyển tới Eye Horus như trên.', 'Suricata, in suricata.yaml: turn on eve-log with filetype: syslog and the types alert, tls and flow, then let rsyslog pass it on as above.')))),
      h('details', h('summary', t('Gửi nhật ký đăng nhập từ máy khác', 'Send login logs from other devices')), others)));
    if (!automatic.firstChild) automatic.replaceChildren(h('p.soft', t('Công cụ tấn công dùng AI, như ARTEX, không có dấu hiệu riêng. Eye Horus tìm cách chúng làm việc: nhanh hơn người, đổi nhiều kiểu tấn công liên tiếp, và máy trong mạng gọi API của dịch vụ AI. Eye Horus chỉ báo, không tự chặn.', 'Attack tools that use AI, such as ARTEX, have no signature of their own. Eye Horus looks for how they work: faster than people, several kinds of attack in a row, and local devices that call the API of AI services. Eye Horus only reports and blocks nothing.')),
      h('details', h('summary', t('Giảm thiệt hại trước khi bị tấn công', 'Limit the damage before an attack')), h('ul', ...[
        t('Bật MFA cho VPN, trang quản trị và email. Tắt đăng nhập SSH bằng mật khẩu.', 'Use MFA for the VPN, admin pages and mail. Turn off SSH passwords.'),
        t('Mỗi tài khoản và dịch vụ chỉ có quyền nó cần. Xóa tài khoản và khóa không dùng.', 'Give each account and service only the rights it needs. Remove unused accounts and keys.'),
        t('Đặt WAF trước trang web, giới hạn số yêu cầu và số lần đăng nhập mỗi IP (limit_req, fail2ban).', 'Put a WAF in front of web sites, and limit requests and logins per address (limit_req, fail2ban).'),
        t('Máy chủ chỉ được ra internet tới nơi nó cần. Máy không dùng AI thì chặn API của dịch vụ AI.', 'Let servers reach only the internet addresses they need. Block AI services for devices that do not use them.'),
        t('Quét máy của bạn ở trang Trợ lý bảo mật và vá trước, vì công cụ tự động tìm lỗi cũ rất nhanh.', 'Scan your own devices on the security assistant page and fix them first: automated tools find old weaknesses quickly.')].map(x => h('li', x)))),
      permits);
    if (document.activeElement !== forward) forward.value = data.forward;
    others.replaceChildren(h('p', t('Linux có rsyslog: chạy trên máy muốn gửi, rồi khởi động lại rsyslog.', 'Linux with rsyslog: run on the device that sends, then restart rsyslog.')),
      copyLine(`echo 'auth,authpriv,kern.* @${own()}:${data.port}' | sudo tee /etc/rsyslog.d/90-eye-horus.conf && sudo systemctl restart rsyslog`),
      h('p', t('MikroTik:', 'MikroTik:')), copyLine(`/system logging action add name=eyehorus target=remote remote=${own()} remote-port=${data.port}; /system logging add topics=system,error action=eyehorus`),
      h('p', t('Nếu máy này bật tường lửa, cho phép mạng nội bộ gửi tới:', 'If this computer has a firewall, let the local network in:')), copyLine(`sudo ufw allow from ${own().replace(/\.\d+$/, '.0/24')} to any port ${data.port} proto udp`),
      h('p.soft', t('Syslog không được mã hóa và có thể bị giả mạo, nên chỉ dùng trong mạng bạn tin. Đã có Wazuh hoặc Elastic thì nối ở trang Liên kết.', 'Syslog is not encrypted and can be forged, so use it only in a network you trust. If you have Wazuh or Elastic, connect it on the Linked view page.')));
  }
  const learnDays = h('input', { type: 'number', min: 1, max: 30, value: '7', 'aria-label': t('Số ngày học', 'Days to learn') });
  const limitInputs = {}, surest = h('input', { type: 'number', min: 0, max: 90 }), quiet = h('input', { type: 'number', min: 0, max: 168 });
  const exRule = h('select'), exSource = h('input', { placeholder: '192.168.1.10', autocomplete: 'off', spellcheck: false }), exAddress = h('input', { placeholder: '192.168.1.20', autocomplete: 'off', spellcheck: false }), exNote = h('input', { maxLength: 100 });
  const exTime = h('select', ...[[1, t('1 giờ', '1 hour')], [24, t('1 ngày', '1 day')], [168, t('7 ngày', '7 days')], [0, t('Luôn luôn', 'Always')]].map(([v, text]) => h('option', { value: String(v) }, text)));
  exTime.value = '24';
  function paintBaseline(post) {
    const b = data.baseline, day = s => Charts.full(s * 1000);
    const start = h('button', { onclick: event => post(event, 'siem/learn', { do: 'start', days: learnDays.value }) }, b.ready ? t('Học lại', 'Learn again') : t('Bắt đầu học', 'Start learning'));
    const what = (x, more) => h('span', h('span.name', x.rule === 'login' ? t('Đăng nhập', 'Login') : ruleName(x.rule)), ' ', h('span.soft.small', [x.source, x.address].filter(Boolean).join(' → ') + (x.detail ? `, ${x.detail}` : '') + (more || '')));
    const habitRows = (list, acts) => list.map(x => h('div.head', what(x, x.peak > 1 ? t(`, nhiều nhất ${x.peak}`, `, at most ${x.peak}`) : ''), h('span.acts', acts(x))));
    const drop = x => h('button', { onclick: event => post(event, 'siem/habit', { name: x.name }) }, t('Xóa', 'Remove'));
    if (!typing(learnBox)) repaint(learnBox,
      h('p', b.learning ? t(`Đang học: đã có nhật ký của ${b.seenDays}/${b.days} ngày, từ ${day(b.started)}. Trong lúc học vẫn báo theo ngưỡng chung.`, `Learning: has logs of ${b.seenDays} of ${b.days} days, since ${day(b.started)}. Alerts go on with the general limits meanwhile.`)
        : b.ready ? t(`Đã học xong lúc ${day(b.finished)}, từ ${b.days} ngày: ${b.known} thói quen, trong đó ${b.logins} kiểu đăng nhập. Cảnh báo so với nền này.`, `Learned on ${day(b.finished)} from ${b.days} days: ${b.known} habits, ${b.logins} of them logins. Alerts are compared with this baseline.`)
          : t('Chưa học nền, nên cảnh báo chỉ dựa vào ngưỡng chung. Cho Eye Horus xem mạng chạy bình thường vài ngày để nó biết máy nào hay làm gì.', 'No baseline yet, so alerts use general limits only. Let Eye Horus watch the network on ordinary days to learn what each device usually does.')),
      b.old ? h('p.soft', t('Nền này đã hơn 90 ngày. Nên học lại nếu mạng đã thay đổi.', 'This baseline is over 90 days old. Learn again if the network has changed.')) : '', b.full ? h('p.soft', t('Nền đã đầy, một số thói quen không được ghi.', 'The baseline is full; some habits were not kept.')) : '',
      data.on ? '' : h('p.soft', t('Cần bật nhận nhật ký ở trên thì mới học được.', 'Turn on the log above to learn.')),
      b.learning ? h('div.form', h('button', { onclick: event => confirmThen(t('Kết thúc học ngay? Học càng ít ngày thì càng dễ báo nhầm việc chỉ làm hằng tuần.', 'Stop learning now? With fewer days, weekly work is more likely to raise an alert.'), () => post(event, 'siem/learn', { do: 'finish' }), t('Dùng ngay', 'Use now')) }, t('Dùng ngay phần đã học', 'Use what was learned')), h('button', { onclick: event => post(event, 'siem/learn', { do: 'cancel' }) }, t('Hủy', 'Cancel')))
        : h('div.form', h('label.field', t('Số ngày học', 'Days to learn'), learnDays), start),
      b.repeated.length ? h('div.stack', h('b', t('Lặp lại nhiều ngày khi học, cần bạn xem', 'Came back on several days, please check')), h('p.soft', t('Eye Horus không tự coi những việc này là bình thường, vì chúng giống tấn công. Bấm Bình thường nếu bạn biết chắc.', 'Eye Horus does not accept these by itself, since they look like attacks. Press Normal if you are certain.')), ...habitRows(b.repeated, x => [h('button', { onclick: event => post(event, 'siem/habit', { name: x.name, accept: 1 }) }, t('Bình thường', 'Normal'))])) : '',
      b.accepted.length ? h('details', h('summary', t(`${b.accepted.length} việc bạn đã coi là bình thường`, `${b.accepted.length} things you accepted`)), h('div.stack', ...habitRows(b.accepted, x => [drop(x)]))) : '',
      b.habits.length ? h('details', h('summary', t('Xem những gì đã học', 'See what was learned')), h('div.stack', h('p.soft', t('Mục lớn nhất ở trên. Nếu thấy điều lạ, xóa nó để Eye Horus báo lại.', 'The largest come first. Remove anything strange, and Eye Horus will report it again.')), ...habitRows(b.habits, x => [drop(x)]))) : '');
    if (!typing(tuneBox)) {
      surest.value = String(b.confidence); quiet.value = String(b.quiet);
      for (const x of b.limits) { const input = limitInputs[x.rule] = limitInputs[x.rule] || h('input', { type: 'number', min: 0, max: x.most }); input.placeholder = t(`tự động (${x.usual})`, `automatic (${x.usual})`); input.value = x.own ? String(x.own) : ''; }
      if (!tuneBox.firstChild) {
        const saveTuning = h('button', { onclick: () => doing(saveTuning, async () => { await act('siem/tune', { confidence: surest.value, quiet: quiet.value, ...Object.fromEntries(Object.entries(limitInputs).map(([k, i]) => [k, i.value])) }); toast(t('Đã lưu.', 'Saved.')); saveTuning.blur(); await load(); }) }, t('Lưu', 'Save'));
        tuneBox.replaceChildren(h('div.form', h('label.field', t('Chỉ báo khi tin cậy từ (%)', 'Report from this confidence (%)'), surest), h('label.field', t('Im lặng sau khi xử lý (giờ)', 'Quiet after Handled (hours)'), quiet)),
          h('details', h('summary', t('Ngưỡng của từng luật', 'Limit of each rule')), h('div.stack', h('p.soft', t('Để trống thì theo nền đã học. Số bạn nhập áp dụng cho mọi máy, thay cho nền.', 'Empty follows the baseline. A number applies to every device instead of the baseline.')), h('div.form', b.limits.map(x => h('label.field', ruleNames[x.rule], limitInputs[x.rule]))))), h('div', saveTuning));
      }
    }
    if (!typing(exceptBox)) {
      if (!exRule.firstChild) exRule.append(h('option', { value: '' }, t('Mọi luật', 'Every rule')), ...Object.keys(ruleNames).filter(k => k !== 'aiservice').map(k => h('option', { value: k }, ruleName(k))));
      const add = h('button', { onclick: () => doing(add, async () => { await act('siem/except', { rule: exRule.value, source: exSource.value.trim(), address: exAddress.value.trim(), note: exNote.value, hours: exTime.value }); exSource.value = exAddress.value = exNote.value = ''; add.blur(); await load(); }) }, t('Thêm', 'Add'));
      exceptBox.replaceChildren(h('p.soft', t('Ví dụ: máy bạn đang dùng để quét mạng trong 1 ngày. Dấu hiệu đã bị đăng nhập trái phép và chuỗi tấn công vẫn luôn được báo.', 'For example the computer you scan from, for a day. A break-in and an attack chain are always reported.')),
        h('div.form', h('label.field', t('Luật', 'Rule'), exRule), h('label.field', t('Từ máy', 'From'), exSource), h('label.field', t('Vào máy', 'To device'), exAddress), h('label.field', t('Trong', 'For'), exTime), h('label.field.grow', t('Lý do', 'Reason'), exNote), add),
        ...b.exceptions.map(x => h('div.head', h('span', h('span.name', x.rule ? ruleName(x.rule) : t('Mọi luật', 'Every rule')), ' ', h('span.soft.small', [`${x.source || t('bất kỳ', 'any')} → ${x.address || t('bất kỳ', 'any')}`, x.until ? (x.until * 1000 < Date.now() ? t('đã hết hạn', 'ended') : t(`đến ${day(x.until)}`, `until ${day(x.until)}`)) : t('luôn luôn', 'always'), t(`đã bỏ qua ${x.hits}`, `${x.hits} ignored`), x.note].filter(Boolean).join(', '))),
          h('span.acts', h('button', { onclick: event => post(event, 'siem/except', { rule: x.rule, source: x.source, address: x.address, remove: 1 }) }, t('Xóa', 'Remove'))))));
    }
  }
  async function load() { const r = await read('siem'); if (!alive) return; data = r; paintState(); paint(); }
  async function follow() { clearTimeout(timer); await load().catch(() => {}); if (alive) timer = setTimeout(follow, 5000); }
  root.append(h('div.head', h('h1', t('Nhật ký bảo mật', 'Security log'))),
    panel(t('Cuộc tấn công đang mở', 'Open attacks'), receiving, status, attacks, unsure),
    panel(t('Sự kiện', 'Events'), null, h('div.form', filter, h('div.grow', find)), list),
    panel(t('Cài đặt', 'Settings'), null, h('div',
      fold(t('Nguồn nhật ký', 'Log sources'), machine),
      fold(t('Học nền', 'Baseline'), learnBox),
      fold(t('Mức báo', 'Sensitivity'), tuneBox),
      fold(t('Ngoại lệ', 'Exceptions'), exceptBox),
      fold(t('Tấn công tự động bằng AI', 'Automated attacks with AI'), automatic),
      fold(t('Gửi cảnh báo sang SIEM khác', 'Send alerts to another SIEM'), h('p.soft', t('Gửi dạng syslog tới một máy trong mạng nội bộ. Để trống là tắt.', 'Sent as syslog to a device of the local network. Empty turns it off.')), h('div.form', h('label.field.grow', t('Máy chủ syslog', 'Syslog server'), forward), keep)))));
  doing(null, async () => { await refreshNetwork().catch(() => {}); await load(); }).then(() => { timer = setTimeout(follow, 5000); });
  return { leave() { alive = false; clearTimeout(timer); } };
};

// --- Network map -------------------------------------------------------------------

pages.ransom = root => {
  let alive = true, timer = null, data = null, suggested = false;
  const verdicts = { hit: ['bad', 'Có dấu vết', 'Traces found'], suspect: ['warn', 'Nghi ngờ', 'Suspect'], unchecked: ['idle', 'Chưa kiểm tra được', 'Not checked'], notseen: ['idle', 'Không thấy dấu hiệu', 'No sign seen'] };
  const computer = ip => deviceName(ip) === ip ? h('span.name', ip) : nameCell({ name: deviceName(ip), ip });
  const at = seconds => seconds ? Charts.full(seconds * 1000) : '–';
  const targets = h('input', { placeholder: '192.168.1.0/24', autocomplete: 'off', spellcheck: false });
  const user = h('input', { placeholder: 'CONGTY\\kiemtra', autocomplete: 'off', spellcheck: false }), password = h('input', { type: 'password', autocomplete: 'off' });
  const thorough = h('input', { type: 'checkbox' });
  const login = h('div.pair'), notes = h('div.stack'), status = h('p.soft', { role: 'status' }), result = h('div.stack'), guide = h('div');
  const go = h('button.main', { onclick: () => doing(go, async () => {
    await act('ransom/scan', { targets: targets.value.trim(), user: user.value.trim(), password: password.value, thorough: thorough.checked ? 1 : 0 });
    password.value = '';
    await load();
  }).then(() => { go.disabled = !data || data.running; }) }, t('Truy vết', 'Trace'));
  const halt = h('button', { hidden: true, onclick: () => doing(halt, () => act('ransom/stop')) }, t('Dừng', 'Stop'));
  const known = h('input', { placeholder: '192.168.1.5', inputmode: 'decimal' }), remark = h('input', { maxlength: 300, placeholder: t('ví dụ: server SQL, đã rút mạng', 'for example: SQL server, unplugged') });
  const mark = h('button', { onclick: () => doing(mark, async () => { await act('ransom/mark', { address: known.value.trim(), note: remark.value.trim() }); known.value = remark.value = ''; await load(); }) }, t('Đánh dấu bị nhiễm', 'Mark as infected'));
  const clear = x => { const b = h('button', { onclick: () => confirmThen(t(`Bỏ ${x.address} khỏi kết quả? Chỉ làm sau khi đã cài lại máy sạch.`, `Remove ${x.address} from the result? Only after it was reinstalled.`), () => doing(b, async () => { await act('ransom/clear', { address: x.address }); await load(); }), t('Bỏ đánh dấu', 'Remove the mark')) }, t('Đã cài lại', 'Reinstalled')); return b; };
  const details = x => h('details', { 'data-id': x.address }, h('summary', words(x)), h('div.inside', table([t('Dấu hiệu', 'Sign'), t('Ở đâu', 'Where'), t('Lúc', 'Time')], x.finds.map(f => [words(f), h('span.small.wrap', f.where || '–'), at(f.time)])),
    x.complete ? null : h('p.note', t('Chưa đọc hết trong thời gian cho phép; số liệu là tối thiểu.', 'Time was up before everything was read; the numbers are minimums.'))));
  function paint() {
    if (!data) return;
    const open = new Set([...result.querySelectorAll('details[open]')].map(d => d.dataset.id));
    go.disabled = data.running; halt.hidden = !data.running;
    login.hidden = !data.login;
    notes.replaceChildren(...[data.tool ? null : h('p.note', t('Máy này chưa cài smbclient nên không đọc được thư mục chia sẻ. Trên Kali: ', 'smbclient is not installed, so no share can be read. On Kali: '), copyLine('sudo apt install smbclient')),
      data.login ? null : h('p.note', t('Trên Windows, Eye Horus dùng tài khoản đang đăng nhập. Muốn dùng tài khoản khác, chạy trước: ', 'On Windows, Eye Horus uses the account that is signed in. For another one, first run: '), copyLine('net use \\\\<IP>\\IPC$ /user:DOMAIN\\name *'))].filter(Boolean));
    status.textContent = data.running ? t(`Đang truy vết ${data.targets}: ${data.done}/${data.total} địa chỉ…`, `Tracing ${data.targets}: ${data.done} of ${data.total} addresses…`) : data.error ? t('Lỗi: ', 'Failed: ') + data.error : data.stopped ? t('Đã dừng giữa chừng.', 'Stopped before the end.') : data.total ? t(`Xong ${data.targets}.`, `Finished ${data.targets}.`) : '';
    if (data.spared.length) status.textContent += ' ' + t(`Không chạm vào máy bạn đã đánh dấu: ${data.spared.join(', ')}.`, `Left alone because you marked them: ${data.spared.join(', ')}.`);
    const marked = data.hosts.filter(x => x.verdict === 'hit' || x.verdict === 'suspect'), others = data.hosts.filter(x => !marked.includes(x));
    result.replaceChildren(marked.length ? table([t('Máy', 'Computer'), t('Kết quả', 'Result'), t('Sớm nhất', 'Earliest'), t('Tài khoản tạo ghi chú', 'Note written by'), t('Chi tiết', 'Details'), ''],
      marked.map(x => [computer(x.address), stateBadge(verdicts[x.verdict]), at(x.first), x.owner || '–', h('div', x.finds.length ? proofLine({ source: t('Tên file trên thư mục chia sẻ', 'File name on a share'), at: x.finds[0].time || x.checked, detail: x.finds[0].where || words(x.finds[0]) }) : null, details(x)), clear(x)])) : empty(data.hosts.length ? t('Chưa thấy máy nào có dấu vết trong những gì đọc được.', 'No computer shows traces in what could be read.') : t('Chưa truy vết lần nào.', 'Nothing was traced yet.')),
      ...(others.length ? [h('details', { 'data-id': 'others' }, h('summary', t(`${others.filter(x => x.verdict === 'unchecked').length} máy chưa kiểm tra được, ${others.filter(x => x.verdict === 'notseen').length} máy không thấy dấu hiệu`, `${others.filter(x => x.verdict === 'unchecked').length} not checked, ${others.filter(x => x.verdict === 'notseen').length} without a sign`)), h('div.inside', table([t('Máy', 'Computer'), t('Kết quả', 'Result'), t('Chi tiết', 'Details'), t('Kiểm tra lúc', 'Checked')], others.map(x => [computer(x.address), stateBadge(verdicts[x.verdict]), h('span.small.wrap', words(x)), at(x.checked)]))))] : []));
    for (const d of result.querySelectorAll('details')) d.open = open.has(d.dataset.id);
    const choices = [...new Set([...marked.map(x => x.address), ...data.plans])], wanted = chosen || (choices.length ? choices[0] : '');
    if (wanted && !choices.includes(wanted)) choices.push(wanted);
    pick.replaceChildren(h('option', { value: '' }, t('Xem chung', 'In general')), ...choices.map(x => h('option', { value: x }, deviceName(x) === x ? x : `${deviceName(x)} (${x})`)));
    pick.value = wanted;
    if (shown !== wanted) showPlan(wanted).catch(e => toast(say(e.message), true));
  }
  // The response: isolate, collect, identify, respond. People run the commands, never this page.
  let chosen = '', shown = null;
  const pick = h('select', { onchange: () => { chosen = pick.value; showPlan(chosen).catch(e => toast(say(e.message), true)); } });
  async function showPlan(address) {
    shown = address;
    const plan = await read('ransom/plan', { address });
    if (!alive || shown !== address) return;
    const other = plan.dataDir === 'data' ? '' : ` --data-dir "${plan.dataDir}"`;
    const phases = [];
    for (const x of plan.steps) { if (!phases.length || phases[phases.length - 1].id !== x.phase) phases.push({ id: x.phase, name: lang === 'vi' ? x.phaseVi : x.phaseEn, steps: [] }); phases[phases.length - 1].steps.push(x); }
    const now = phases.find(p => p.steps.some(x => !x.done));
    const step = x => {
      const tick = h('input', { type: 'checkbox', checked: x.done, disabled: !address, onchange: () => doing(tick, async () => { await act('ransom/step', { address, step: x.id, done: tick.checked ? 1 : 0 }); await showPlan(address); if (x.id === 'offline') await load(); }).then(() => { tick.disabled = !address; }) });
      return h('div.stack.response', h('label.tick', tick, h('span', words(x))),
        x.done ? h('p.soft.small', `${at(x.time)} · ${x.person}${x.note ? ': ' + x.note : ''}`) : null,
        x.done || !(x.commands.length || x.evidence) ? null : h('details', { 'data-step': x.id }, h('summary', t('Cách làm', 'How')), h('div.inside', x.commands.map(c => h('div', h('div.small', words(c)), c.text ? copyLine(c.text) : null)),
          x.evidence ? h('div', h('div.small', t('Niêm phong file thu được, trên máy sạch', 'Seal the collected file, on a clean computer')), copyLine(`eye_horus --ransom seal ${address || '<IP>'} ${x.id} <file>${other}`)) : null)));
    };
    const open = new Set([...guide.querySelectorAll('details[open]')].map(d => d.dataset.step)), fresh = !guide.childElementCount || guide.dataset.for !== address;
    guide.dataset.for = address;
    guide.replaceChildren(...phases.map((p, i) => h('details', { 'data-step': p.id }, h('summary', `${i + 1}. ${p.name}`, address ? ` (${p.steps.filter(x => x.done).length}/${p.steps.length})` : ''), h('div.inside',
      p.id === 'respond' && address && !plan.collected ? h('p.note', t('Chưa thu đủ chứng cứ: chưa dọn, chưa cài lại máy này.', 'The evidence is not complete: do not clean or reinstall this computer yet.')) : null,
      p.steps.map(step), p.id === 'identify' ? h('div.stack', h('div.form', h('div.grow', clue), recognise), family) : null))),
      plan.package ? h('p.soft.small', t('Gói bằng chứng: ', 'Evidence package: '), plan.package) : '');
    for (const d of guide.querySelectorAll('details')) d.open = fresh ? !!now && d.dataset.step === now.id : open.has(d.dataset.step);
  }
  // From afar, when nobody can go to the computer. A person starts each action.
  let remoteTimer = null;
  const admin = h('input', { placeholder: 'Administrator', autocomplete: 'off', spellcheck: false }), adminKey = h('input', { type: 'password', autocomplete: 'off' });
  const remoteLog = h('div.stack', { role: 'status' }), remoteNote = h('div'), remoteLogin = h('div.pair', h('label.field', t('Tài khoản quản trị của máy đó', 'Administrator of that computer'), admin), h('label.field', t('Mật khẩu (không được lưu)', 'Password (not stored)'), adminKey));
  const remoteAct = (action, name, question, main) => { const b = h(main ? 'button.main' : 'button', { onclick: () => {
    if (!shown) { toast(t('Chọn một máy ở góc trên trước.', 'Choose a computer at the top first.'), true); return; }
    confirmThen(question(shown), () => doing(b, async () => { await act('ransom/remote', { action, address: shown, user: admin.value.trim(), password: adminKey.value }); await showRemote(); }), name);
  } }, name); return b; };
  const remoteButtons = [
    remoteAct('isolate', t('Cô lập từ xa', 'Isolate from afar'), ip => t(`Tường lửa của ${ip} sẽ chặn mọi kết nối, trừ với máy này. Người dùng và phần mềm đang nối tới nó sẽ mất kết nối.`, `The firewall of ${ip} will block every connection except with this computer. People and programs that use it lose their connection.`), true),
    remoteAct('collect', t('Thu chứng cứ từ xa', 'Collect from afar'), ip => t(`Đăng nhập vào ${ip}, lấy kết nối, tiến trình, registry, nhật ký rồi niêm phong? Việc này để lại dấu vết trên máy đó.`, `Sign in to ${ip}, take connections, processes, registry and logs, and seal them? This leaves traces on that computer.`)),
    remoteAct('release', t('Gỡ cô lập', 'Release'), ip => t(`Trả lại tường lửa cũ của ${ip}? Máy sẽ vào lại mạng.`, `Put the old firewall of ${ip} back? It returns to the network.`))];
  async function showRemote() {
    clearTimeout(remoteTimer);
    const r = await read('ransom/remote');
    if (!alive) return;
    remoteLogin.hidden = !r.login;
    for (const b of remoteButtons) b.disabled = r.running;
    remoteNote.replaceChildren(...[r.tool ? null : h('p.note', t('Máy này còn thiếu công cụ. Trên Kali: ', 'Tools are missing. On Kali: '), copyLine('sudo apt install smbclient samba-common-bin')),
      r.login ? null : h('p.note', t('Trên Windows, hãy đăng nhập trước: ', 'On Windows, sign in first: '), copyLine('net use \\\\<IP>\\IPC$ /user:Administrator *'))].filter(Boolean));
    remoteLog.replaceChildren(...(r.address ? [h('p', h('b', r.address), r.running ? t(': đang làm…', ': working…') : r.done ? t(': xong', ': done') : t(': không xong', ': failed')), h('ul.reasons', r.lines.map(x => h('li.hash', words(x))))] : []));
    if (r.running) { remoteBusy = true; remoteTimer = setTimeout(() => showRemote().catch(() => {}), 1000); }
    else if (remoteBusy) { remoteBusy = false; adminKey.value = ''; await load(); await showPlan(shown || ''); }
  }
  let remoteBusy = false;
  // Free decryptors: names and pages only. Nothing is downloaded or run from here.
  const cureTable = list => table([t('Dòng mã độc', 'Family'), t('Công cụ của', 'Tool by'), t('Điều kiện', 'Limits'), ''], list.map(x => [h('span.name', x.family), x.publisher, h('span.small.wrap', words(x) || '–'), h('a', { href: x.source, target: '_blank', rel: 'noopener noreferrer' }, t('Trang tải', 'Page'))]));
  const cureSearch = h('input', { 'aria-label': t('Tìm dòng mã độc', 'Find a family'), placeholder: t('Tên dòng mã độc, ví dụ Phobos', 'Name of the family, such as Phobos'), autocomplete: 'off', spellcheck: false, oninput: () => paintCures() });
  const cureList = h('div.stack', { role: 'status' }), cureWays = h('div.stack');
  let cures = null;
  function paintCures() {
    const wanted = cureSearch.value.trim().toLowerCase(), found = wanted ? cures.cures.filter(x => x.family.toLowerCase().includes(wanted)) : [];
    cureList.replaceChildren(!wanted ? h('p.soft.small', t(`${cures.cures.length} dòng có công cụ miễn phí, tính đến ${cures.asOf}.`, `${cures.cures.length} families have a free tool, as of ${cures.asOf}.`)) : found.length ? cureTable(found) : h('p.soft', t('Chưa có công cụ miễn phí trong danh sách cho tên này.', 'No free tool in the list for this name.')));
  }
  read('ransom/cures').then(r => {
    if (!alive) return;
    cures = r; paintCures();
    cureWays.replaceChildren(h('details', h('summary', t('Các cách lấy lại dữ liệu', 'Ways to get data back')), h('div.inside', h('ol.steps', r.ways.map(x => h('li', words(x)))))),
      h('details', h('summary', t('Trước khi chạy công cụ giải mã', 'Before running a decryptor')), h('div.inside', h('ol.steps', r.care.map(x => h('li', words(x)))))));
  }).catch(e => toast(say(e.message), true));
  const clue = h('input', { maxlength: 260, 'aria-label': t('Tên ghi chú hoặc đuôi file', 'Name of the note, or extension'), placeholder: t('Tên ghi chú hoặc đuôi file, ví dụ .lockbit', 'Name of the note or extension, such as .lockbit'), autocomplete: 'off', spellcheck: false }), family = h('div', { role: 'status' });
  const recognise = h('button', { onclick: () => doing(recognise, async () => {
    const r = await read('ransom/identify', { name: clue.value.trim() });
    family.replaceChildren(h('p', h('b', r.family || t('Chưa rõ dòng nào', 'Unknown family')), '. ', words(r), '.'), h('ul.reasons', r.advice.map(x => h('li', words(x)))),
      r.cures.length ? cureTable(r.cures) : r.family ? h('p.soft', t('Chưa có công cụ giải mã miễn phí trong danh sách.', 'No free decryptor in the list.')) : '');
  }) }, t('Nhận dạng', 'Identify'));
  async function load() {
    clearTimeout(timer);
    data = await read('ransom');
    if (!alive) return;
    if (!suggested) {
      suggested = true;
      const own = network.interfaces.map(i => i.ip).find(ip => !publicIp(ip) && !/^(127|169)\./.test(ip));
      if (own && !targets.value) targets.value = own.replace(/\d+$/, '0/24');
    }
    paint();
    if (data.running) timer = setTimeout(() => load().catch(() => {}), 1000);
  }
  root.append(h('h1', t('Ứng cứu và truy vết ransomware', 'Ransomware response and trace')),
    h('p.note.bad', t('Không chạy Eye Horus trên máy bị nhiễm. Không tắt nguồn máy đó. Chưa đủ chứng cứ thì chưa dọn, chưa cài lại.', 'Do not run Eye Horus on an infected computer. Do not switch that computer off. Do not clean or reinstall before the evidence is complete.')),
    panel(t('Kết quả', 'Result'), null, result, h('p.soft.small', t('"Không thấy" chỉ nói về file đã đọc được, không có nghĩa là máy sạch. Máy có file bị mã hóa trên thư mục chia sẻ có thể chỉ là nạn nhân của một máy khác.', '"No sign" only speaks for what was read; it does not mean clean. A computer with encrypted files on a share may only be the victim of another one.'))),
    panel(t('Quy trình ứng cứu', 'Response'), h('label', h('span.soft.small', t('Máy ', 'Computer ')), pick),
      h('p.soft', t('Làm theo thứ tự: giữ chứng cứ trước, xử lý sau. Eye Horus chỉ hướng dẫn và ghi lại, bạn là người chạy lệnh.', 'Work in this order: evidence first, repair later. Eye Horus guides and records, you run the commands.')), guide),
    panel(t('Giải mã', 'Decryption'), null,
      h('p.soft', t('Eye Horus không tự giải mã. Nó chỉ ra công cụ miễn phí của các hãng và cảnh sát. Chỉ chạy trên bản sao của file.', 'Eye Horus does not decrypt. It names the free tools of vendors and the police. Run them only on copies of the files.')), cureSearch, cureList, cureWays),
    panel(t('Can thiệp từ xa', 'From afar'), null,
      h('p.soft', t('Dùng khi không có ai tại chỗ, cho máy Windows đang chọn ở trên. Rút mạng hoặc snapshot máy ảo vẫn tốt hơn: cách này phải đăng nhập và để lại dấu vết. Dùng tài khoản Administrator của chính máy đó, đừng dùng tài khoản quản trị miền.', 'For when nobody can go there, for the Windows computer chosen above. Unplugging it or a snapshot of a virtual machine is better: this signs in and leaves traces. Use the Administrator account of that computer, not a domain administrator.')),
      remoteNote, remoteLogin, h('div.actions', remoteButtons), remoteLog),
    panel(t('Tìm trong mạng nội bộ', 'Search the local network'), null,
      h('p.soft', t('Tìm ghi chú tống tiền, file bị mã hóa và dấu vết ransomware trên thư mục chia sẻ của từng máy. Chỉ đọc tên file, không sửa, không chặn, không giải mã. Chạy từ một máy sạch, sau khi đã cô lập máy bị nhiễm.', 'Looks for ransom notes, encrypted files and traces of ransomware on the shares of each computer. It reads file names only; it changes, blocks and decrypts nothing. Run it on a clean computer after the infected ones are isolated.')),
      notes, h('div.pair', h('label.field', t('Mạng hoặc IP', 'Network or addresses'), targets)), login,
      h('label.tick', thorough, t('Đọc kỹ: tối đa 15 phút mỗi máy thay vì 1 phút', 'Thorough: up to 15 minutes for each computer instead of 1')), h('div.actions', go, halt), status),
    panel(t('Máy đã biết bị nhiễm', 'A computer you know is infected'), null, h('p.soft', t('Đánh dấu máy đã cô lập trước khi truy vết: Eye Horus sẽ không kết nối tới máy đó, để giữ nguyên chứng cứ.', 'Mark isolated computers before a trace: Eye Horus will not connect to them, so the evidence stays as it is.')), h('div.pair', h('label.field', 'IPv4', known), h('label.field', t('Ghi chú', 'Note'), remark)), h('div.actions', mark)));
  login.append(h('label.field', t('Tài khoản đọc thư mục chia sẻ (có thể bỏ trống)', 'Account that may read the shares (optional)'), user), h('label.field', t('Mật khẩu (không được lưu)', 'Password (not stored)'), password),
    h('p.soft.small', t('Đừng dùng tài khoản quản trị miền khi mạng đang bị tấn công. Hãy tạo tài khoản tạm và khóa nó khi xong.', 'Do not use a domain administrator while the network is under attack. Make a temporary account and disable it afterwards.')));
  load().catch(e => toast(say(e.message), true));
  showRemote().catch(() => {});
  return { leave: () => { alive = false; clearTimeout(timer); clearTimeout(remoteTimer); } };
};

pages.map = root => {
  let linked = null, links = [], nodes = [], moved = JSON.parse(store.get('map', '{}')), snmp = false;
  const canvas = h('div'), cables = h('div'), job = h('p.soft');
  const listenTo = h('select', { 'aria-label': t('Card mạng dây', 'Wired interface') }), listen = h('button.main', { onclick: () => doing(listen, async () => { await act('capture', { interface: listenTo.value, seconds: 65, discovery: 1 }); watch(); }) }, t('Nghe switch 65 giây', 'Listen for 65 seconds'));
  const switchIp = h('input', { placeholder: '192.168.1.2', inputmode: 'decimal' }), version = h('select', h('option', { value: '3' }, 'SNMPv3'), h('option', { value: '2c' }, 'SNMPv2c'));
  const ask = h('button', { onclick: () => doing(ask, async () => { const r = await act('topology/snmp', { target: switchIp.value, version: version.value }); toast(t(`${r.name}: ${r.links} thiết bị nối vào.`, `${r.name}: ${r.links} neighbours.`)); await load(); }) }, t('Đọc switch', 'Read switch'));
  let timer = null, again = null, follow = null, alive = true;
  const drawVersion = snmpVersion(), progress = h('p.soft');
  const auto = h('button.main', { onclick: () => confirmThen(t('Eye Horus sẽ hỏi từng thiết bị đã biết trong mạng nội bộ bằng tài khoản SNMP của bạn để tìm dây nối. Chỉ làm trong mạng bạn quản lý. Với SNMPv2c, tên cộng đồng đi qua mạng ở dạng đọc được.', 'Eye Horus asks each known device of the local network with your SNMP account to find the cables. Only do this in a network you manage. With SNMPv2c the community travels in clear text.'), () => doing(auto, async () => { await act('map/discover', { version: drawVersion.value }); await discovery(); }), t('Vẽ', 'Draw')) }, t('Tự vẽ sơ đồ', 'Draw the map'));
  async function discovery() {
    clearTimeout(follow);
    const r = (await read('snmp')).discovery;
    if (!alive) return;
    auto.disabled = r.running;
    progress.textContent = r.running ? t(`Đã hỏi ${r.asked}/${r.total} thiết bị, ${r.answered} trả lời…`, `Asked ${r.asked} of ${r.total} devices, ${r.answered} answered…`) : r.error ? say(r.error) : r.finished ? r.answered ? t(`${r.answered} thiết bị trả lời SNMP, tìm thấy ${r.cables} dây nối.`, `${r.answered} devices answered SNMP, ${r.cables} cables found.`) : t('Không thiết bị nào trả lời SNMP. Hãy quét mạng ở trang Thiết bị trước, bật SNMP trên switch và kiểm tra Tài khoản SNMP.', 'No device answered SNMP. Scan the network on the Devices page first, turn SNMP on at the switch and check the SNMP account.') : '';
    if (r.running) follow = setTimeout(() => discovery().then(() => auto.disabled || load()).catch(() => {}), 1000);
  }
  // The joined view of every connected system, seen from this computer.
  function buildLinked() {
    const gateway = (network.routes.find(r => r.network === '0.0.0.0/0' && r.gateway) || {}).gateway;
    const byId = new Map(linked.assets.map(a => [a.id, a])), shown = new Set(), tiers = new Map();
    for (const a of linked.assets) {
      if (shown.size >= 120) break;
      for (let x = a; x && !shown.has(x.id); x = byId.get(x.upstream)) shown.add(x.id);
    }
    const tier = a => {
      if (a.self) return 2;
      if (a.id === gateway) return 1;
      if (a.address && publicIp(a.address)) return -1;
      if (!tiers.has(a.id)) { tiers.set(a.id, 3); const up = byId.get(a.upstream); tiers.set(a.id, up && !up.self && up.id !== gateway ? Math.max(3, tier(up) + 1) : 3); }
      return tiers.get(a.id);
    };
    nodes = [...shown].map(id => byId.get(id)).map(a => ({ id: a.id, tier: tier(a), name: !a.address && assetName(a) === a.id ? t('Chưa rõ máy', 'Unknown') : assetName(a), sub: a.address || (assetName(a) === a.id ? a.id : ''), self: a.self, kind: assetStates[a.state][0], asset: a }));
    const edges = linked.edges.filter(e => shown.has(e.from) && shown.has(e.to)).map(e => { const far = byId.get(e.to); return [far.address && publicIp(far.address) ? 'net' : e.from, e.to, e.label.replace(/^ – | – $/g, ''), e.source]; });
    if (gateway || nodes.some(n => n.tier === -1)) { nodes.push({ id: 'net', tier: 0, name: 'Internet', sub: '', kind: nodes.some(n => n.tier === -1 && n.kind === 'good') ? 'good' : 'idle' }); edges.push([shown.has(gateway) ? gateway : (linked.assets.find(a => a.self) || {}).id, 'net', '']); }
    return edges;
  }
  const details = n => { if (n.asset) openAsset(n.asset, linked.assets, load); else if (n.device) openDevice(n.device.id); };
  function build() {
    if (linked) return buildLinked();
    const gateway = (network.routes.find(r => r.network === '0.0.0.0/0' && r.gateway) || {}).gateway;
    const own = new Set(network.interfaces.map(i => i.ip));
    const device = ip => state.devices.find(d => d.ip === ip);
    nodes = [];
    const edges = [];
    const add = (id, tier, name, sub, extra) => { let n = nodes.find(x => x.id === id); if (!n) nodes.push(n = Object.assign({ id, tier, name, sub }, extra)); return n; };
    const kindOf = d => d ? healths[d.health][0] : 'idle';
    add('self', 2, network.host || t('Máy này', 'This computer'), [...own][0] || '', { self: true, kind: 'good' });
    if (gateway) { const d = device(gateway); add(gateway, 1, d ? d.name : t('Cổng mạng', 'Gateway'), gateway, { device: d, kind: kindOf(d) }); edges.push(['self', gateway]); }
    const outside = state.devices.filter(d => publicIp(d.ip));
    if (gateway || outside.length) { add('net', 0, 'Internet', '', { kind: outside.some(d => d.health === 'online') ? 'good' : 'idle' }); edges.push([gateway || 'self', 'net']); }
    for (const d of state.devices) {
      if (d.ip === gateway || own.has(d.ip) || d.ip.startsWith('127.')) continue;
      add(d.ip, publicIp(d.ip) ? -1 : 3, d.name, d.ip, { device: d, kind: kindOf(d) });
      edges.push([d.ip, publicIp(d.ip) ? 'net' : gateway || 'self']);
    }
    for (const link of links) {
      if (link.status === 'stale' || !link.remote.id) continue;
      const end = (e, address) => e.id === 'host:' + network.host ? 'self' : address && nodes.some(n => n.id === address) ? address : (add(e.id, e.id.startsWith('host:') ? 3 : 1, e.name || e.id, address || '', { kind: 'idle' }), e.id);
      edges.push([end(link.local), end(link.remote, link.address), `${link.local.port} – ${link.remote.port}`]);
    }
    return edges;
  }
  function draw() {
    const edges = build(), W = 1180, perRow = 6, rows = [];
    for (const tier of [...new Set(nodes.map(n => n.tier))].sort((a, b) => a - b)) { const own = nodes.filter(n => n.tier === tier); for (let i = 0; i < own.length; i += perRow) rows.push(own.slice(i, i + perRow)); }
    rows.forEach((row, y) => row.forEach((n, x) => { n.x = W * (x + 1) / (row.length + 1); n.y = 42 + y * 104; if (moved[n.id]) [n.x, n.y] = moved[n.id]; }));
    const H = Math.max(160, ...nodes.map(n => n.y + 42));
    const svg = s('svg', { class: 'map', viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': t('Sơ đồ mạng', 'Network map') });
    const lines = edges.map(([a, b, label, source]) => ({ a: nodes.find(n => n.id === a), b: nodes.find(n => n.id === b), label, source })).filter(e => e.a && e.b);
    for (const e of lines) {
      e.line = s('line', { class: e.label || e.source === 'lldp' || e.source === 'fdb' ? 'edge cable' : e.source === 'parent' ? 'edge parent' : 'edge' });
      svg.append(e.line);
      if (e.label) { e.text = s('text', { class: 'sub port', 'text-anchor': 'middle' }); e.text.textContent = e.label; svg.append(e.text); }
    }
    const place = () => {
      for (const e of lines) {
        for (const [k, v] of Object.entries({ x1: e.a.x, y1: e.a.y, x2: e.b.x, y2: e.b.y })) e.line.setAttribute(k, v);
        if (e.text) { e.text.setAttribute('x', (e.a.x + e.b.x) / 2); e.text.setAttribute('y', (e.a.y + e.b.y) / 2 + 4); }
      }
      for (const n of nodes) n.g.setAttribute('transform', `translate(${n.x - 74} ${n.y - 24})`);
    };
    const cut = (text, max) => text.length > max ? text.slice(0, max - 1) + '…' : text;
    for (const n of nodes) {
      const name = s('text', { x: 28, y: n.sub ? 20 : 29 }), sub = s('text', { class: 'sub', x: 28, y: 37 }), full = s('title');
      name.textContent = cut(n.name, 15);
      sub.textContent = cut(n.sub, 17);
      full.textContent = `${n.name} ${n.sub}` + (n.asset ? `, ${t(...assetStates[n.asset.state].slice(1))}, ${t('rủi ro', 'risk')} ${n.asset.risk}` + (n.asset.reasons.length ? '\n' + n.asset.reasons.map(r => lang === 'vi' ? r.vi : r.en).join('\n') : '') : n.device ? ', ' + healthText(n.device.health) : '');
      const dot = s('path', { class: n.kind, d: marks[n.kind], transform: 'translate(10 18)' });
      n.g = s('g', { class: 'node' + (n.self ? ' self' : '') + (n.asset && n.asset.ransom ? ` ransom ${n.asset.ransom}` : n.asset && n.asset.risk >= 45 ? ' hot' : n.asset && n.asset.risk >= 20 ? ' warm' : ''), tabindex: 0 }, full, s('rect', { width: 148, height: 48, rx: 8 }), dot, name, sub);
      let start = null;
      n.g.addEventListener('pointerdown', e => { start = [e.clientX, e.clientY, n.x, n.y, false]; n.g.setPointerCapture(e.pointerId); });
      n.g.addEventListener('pointermove', e => {
        if (!start) return;
        const zoom = W / svg.getBoundingClientRect().width, dx = (e.clientX - start[0]) * zoom, dy = (e.clientY - start[1]) * zoom;
        if (Math.hypot(dx, dy) > 5) start[4] = true;
        if (start[4]) { n.x = Math.max(76, Math.min(W - 76, start[2] + dx)); n.y = Math.max(26, Math.min(H - 26, start[3] + dy)); place(); }
      });
      n.g.addEventListener('pointerup', () => { if (!start) return; if (start[4]) { moved[n.id] = [n.x, n.y]; store.set('map', JSON.stringify(moved)); } else details(n); start = null; });
      n.g.addEventListener('keydown', e => { if (e.key === 'Enter') details(n); });
      svg.append(n.g);
    }
    place();
    canvas.replaceChildren(svg);
  }
  function drawCables() {
    const status = { both: ['good', t('Hai đầu đều xác nhận', 'Both ends agree')], one: ['warn', t('Mới đọc một đầu', 'One end read')], multiple: ['warn', t('Nhiều thiết bị trên một cổng', 'Several on one port')], stale: ['idle', t('Cũ hơn 24 giờ', 'Older than 24 h')] };
    const rows = links.filter(l => l.remote.id);
    cables.replaceChildren(rows.length ? table([t('Từ', 'From'), t('Cổng', 'Port'), t('Tới', 'To'), t('Cổng', 'Port'), t('Nguồn', 'Source'), t('Độ tin cậy', 'Confidence'), t('Lúc', 'Seen')], rows.map(l => [l.local.name || l.local.id, l.local.port, h('span', h('span.name', l.remote.name || l.remote.id), h('span.soft.small', l.address)), l.remote.port, l.source.toUpperCase(), h(`span.state.${status[l.status][0]}`, mark(status[l.status][0]), status[l.status][1]), Charts.full(l.seen * 1000)]))
      : empty(t('Chưa đọc được dây nào. Cắm dây mạng vào switch có bật LLDP hoặc CDP, rồi nghe switch hoặc đọc bằng SNMP ở trên.', 'No cables read yet. Connect to a switch with LLDP or CDP on, then listen or read it by SNMP above.')));
  }
  async function load() { const r = await read('topology'), all = guest ? null : await read('hub').catch(() => null); links = r.links; snmp = r.snmp; linked = all; if (alive) { draw(); drawCables(); ask.disabled = !snmp; } }
  async function watch() {
    clearTimeout(timer);
    if (!alive) return;
    const r = (await read('capture')).job;
    if (r.running && r.discovery) {
      job.textContent = t(`Đang nghe ${r.interface}, còn ${Math.max(0, Math.round(r.seconds - (Date.now() - r.startedMs) / 1000))} giây…`, `Listening on ${r.interface}, ${Math.max(0, Math.round(r.seconds - (Date.now() - r.startedMs) / 1000))} s left…`);
      timer = setTimeout(watch, 1000);
    } else if (r.started && r.discovery) {
      job.textContent = r.error ? captureProblem(r.error) : r.links > 0 ? t(`Nghe thấy ${r.links} thiết bị.`, `Heard ${r.links} devices.`) : t('Không nghe thấy switch nào. Hãy dùng card mạng dây và kiểm tra LLDP hoặc CDP đã bật.', 'No switch heard. Use a wired interface and check that LLDP or CDP is on.');
      await load();
    }
  }
  root.append(h('div.head', h('h1', t('Sơ đồ mạng', 'Network map')), h('button', { onclick: () => { moved = {}; store.set('map', '{}'); draw(); } }, t('Sắp xếp lại', 'Reset layout'))),
    panel(null, null, canvas, h('div.keys', h('span.soft.small', t('Kéo để di chuyển, bấm để xem chi tiết.', 'Drag to move, click for details.')), key(t('Cùng mạng (suy ra từ địa chỉ)', 'Same network (from addresses)'), 'var(--ink2)'), key(t('Dây thật do switch báo', 'Cable reported by a switch'), 'var(--accent)'), guest ? null : key(t('Cha con trong Checkmk', 'Parent in Checkmk'), 'var(--s3)'), guest ? null : key(t('Có dấu vết ransomware', 'Ransomware traces'), '#d63cff'), guest ? null : key(t('Rủi ro cao', 'High risk'), 'var(--bad)'), guest ? null : key(t('Rủi ro vừa', 'Medium risk'), 'var(--warn)'))),
    guest ? '' : panel(null, null, h('div', fold(t('Tự vẽ sơ đồ bằng SNMP', 'Draw the map with SNMP'), h('p.soft', t('Hỏi switch và router xem cổng nào nối với máy nào, rồi vẽ lại sơ đồ.', 'Asks switches and routers which port leads to which device, then draws the map again.')), h('div.form.own', drawVersion, auto, h('button', { onclick: () => doing(null, () => snmpAccount()) }, t('Tài khoản SNMP', 'SNMP account'))), progress),
      fold(t('Đọc dây nối từ switch', 'Read the cables from a switch'), h('div.form.own', h('label.field', t('Card mạng dây', 'Wired interface'), listenTo), listen, h('label.field', t('Hoặc địa chỉ switch', 'Or switch address'), switchIp), version, ask), job))),
    panel(t('Dây mạng vật lý', 'Physical cables'), null, cables));
  doing(null, async () => {
    if (guest) { await refreshNetwork(); await load(); return; }
    const list = await read('capture', { list: 1 });
    listenTo.replaceChildren(...list.interfaces.filter(i => i.mac).map(i => h('option', { value: i.name }, i.description || i.name)));
    listen.disabled = !listenTo.options.length;
    await refreshNetwork();
    if ([...listenTo.options].some(o => o.value === network.main)) listenTo.value = network.main;
    await load();
    watch();
    await discovery();
    again = setInterval(() => { if (!dialog.open && !document.hidden) load().catch(() => {}); }, 30000);
  });
  let last = '';
  return { state() { const now = JSON.stringify(state.devices.map(d => [d.id, d.ip, d.name, d.health])); if (now !== last && network.interfaces.length) draw(); last = now; }, leave() { alive = false; clearTimeout(timer); clearTimeout(follow); clearInterval(again); } };
};

// --- Packets -----------------------------------------------------------------------

const captureProblem = text => /permi|operation not|denied|root|administrator|cap_net/i.test(text)
  ? state.platform === 'windows' ? t('Bắt gói cần quyền quản trị. Hãy mở mục "Eye Horus (Administrator)" trong Start menu.', 'Packet capture needs administrator rights. Open "Eye Horus (Administrator)" in the Start menu.')
    : t('Bắt gói cần quyền root. Bấm Dừng Eye Horus, rồi mở lại bằng lệnh: sudo eye-horus', 'Packet capture needs root. Stop Eye Horus, then start it with: sudo eye-horus')
  : say(text);
pages.capture = root => {
  const groups = ['TCP', 'UDP', 'ICMP', 'ARP', 'IPv6', t('Khác', 'Other')];
  let timer = null, alive = true, wasRunning = false;
  const pick = h('select'), seconds = h('select', [10, 30, 60, 300].map(n => h('option', { value: String(n) }, n < 60 ? t(`${n} giây`, `${n} s`) : t(`${n / 60} phút`, `${n / 60} min`))));
  seconds.value = '30';
  const promiscuous = h('input', { type: 'checkbox' }), save = h('input', { type: 'checkbox' });
  const go = h('button.main', { onclick: () => doing(go, async () => { if (wasRunning) await act('capture/stop'); else await act('capture', { interface: pick.value, seconds: seconds.value, promiscuous: promiscuous.checked ? 1 : 0, save: save.checked ? 1 : 0 }); await load(); }) });
  const problem = h('div'), facts = h('dl.facts'), host = h('div'), keys = h('div.keys', groups.map((g, i) => key(g, '--s' + (i + 1), true))), apps = h('div'), hosts = h('div'), talks = h('div'), files = h('div');
  const chart = new Charts.TimeChart(host, { height: 240, mode: 'stack', floor: 125, format: rateText, label: t('Lưu lượng theo giao thức mỗi giây', 'Traffic per protocol and second') });
  function paint(r) {
    wasRunning = r.running;
    go.textContent = r.running ? t('Dừng bắt gói', 'Stop capture') : t('Bắt đầu bắt gói', 'Start capture');
    problem.replaceChildren(...(r.error ? [h('p.note.bad', captureProblem(r.error))] : r.running && state.platform === 'windows' && !r.frames ? [h('p.note', t('Windows giao kết quả khi lượt bắt kết thúc.', 'Windows hands over the result when the capture ends.'))] : []));
    const shown = r.started && !r.discovery;
    facts.replaceChildren(...[[t('Số gói', 'Packets'), digits(shown ? r.frames : 0, 0)], [t('Dung lượng', 'Volume'), sizeText(shown ? r.bytes : 0)], [t('Kết nối mới (SYN)', 'New connections (SYN)'), digits(shown ? r.syns : 0, 0)], [t('Kết nối bị ngắt (RST)', 'Resets (RST)'), digits(shown ? r.resets : 0, 0)], [t('Gói hỏng', 'Damaged'), digits(shown ? r.malformed : 0, 0)], [t('Bỏ sót', 'Missed'), shown && r.dropped >= 0 ? digits(r.dropped, 0) : '–']].map(([a, b]) => h('div', h('dt', a), h('dd', b))));
    const x = shown ? r.series.map(p => p[0]) : [];
    const end = x.length ? Math.max(x[x.length - 1], r.startedMs + 10000) : 0;
    chart.set(x, groups.map((name, i) => ({ name, color: '--s' + (i + 1), values: x.map((_, k) => r.series[k][i + 1]) })), x.length ? [Math.min(x[0], r.startedMs), end] : null, r.running ? t('Đang chờ gói tin…', 'Waiting for packets…') : t('Chọn card mạng rồi bấm Bắt đầu bắt gói.', 'Choose an interface, then start the capture.'));
    const label = { Unknown: t('Không nhận ra', 'Not recognised') };
    const nothing = () => empty(t('Chưa có dữ liệu.', 'Nothing yet.'));
    apps.replaceChildren(shown && r.apps.length ? bars(r.apps.sort((a, b) => b[2] - a[2]).map(a => ({ name: label[a[0]] || a[0], value: a[2], title: digits(a[1], 0) + t(' gói', ' packets') })), sizeText) : nothing());
    hosts.replaceChildren(shown && r.hosts.length ? bars(r.hosts.map(a => ({ name: a[0], value: a[2], title: digits(a[1], 0) + t(' gói', ' packets') })), sizeText) : nothing());
    talks.replaceChildren(shown && r.conversations.length ? table([t('Giữa hai máy', 'Between'), { num: t('Số gói', 'Packets') }, { num: t('Dung lượng', 'Volume') }], r.conversations.map(a => [a[0], digits(a[1], 0), sizeText(a[2])])) : nothing());
  }
  async function load(list) {
    clearTimeout(timer);
    try {
      const before = wasRunning, r = await read('capture', list ? { list: 1 } : {});
      if (!alive) return;
      paint(r.job);
      if (list) {
        pick.replaceChildren(...r.interfaces.map(i => h('option', { value: i.name }, i.description || i.name)));
        if (r.interfaces.some(i => i.name === network.main)) pick.value = network.main;
        if (r.problem && !r.interfaces.length) problem.replaceChildren(h('p.note.bad', captureProblem(r.problem)));
        go.disabled = !r.interfaces.length;
        files.replaceChildren(r.files.length ? h('ul.list', r.files.map(f => h('li', h('span', Charts.full(Number(f.match(/\d+/)[0]) * 1000)), h('a.button', { href: '/api/captures/file?' + query({ name: f }) }, t('Tải PCAP', 'Download PCAP'))))) : empty(t('Chưa lưu lượt nào. Chọn "Lưu file PCAP" trước khi bắt.', 'Nothing saved. Tick "Save PCAP file" before a capture.')));
      } else if (before && !r.job.running) { load(true); return; }
      if (r.job.running) timer = setTimeout(load, 1000);
    } catch (e) { if (alive) timer = setTimeout(load, 3000); }
  }
  root.append(h('div.head', h('h1', t('Bắt gói', 'Packets'))),
    panel(null, null, h('div.form', h('label.field', t('Card mạng', 'Interface'), pick), h('label.field', t('Thời gian', 'Duration'), seconds), h('label.tick', save, t('Lưu file PCAP', 'Save PCAP file')), h('label.tick', promiscuous, t('Nhận cả gói gửi cho máy khác', 'Also packets for other computers')), go), problem, facts, keys, host,
      h('p.soft.small', t('Eye Horus chỉ đọc phần đầu gói. Nội dung tin nhắn, mật khẩu không được đọc hay lưu. Chỉ dùng trên mạng của bạn hoặc mạng bạn được phép kiểm tra.', 'Eye Horus reads packet headers only. Messages and passwords are neither read nor stored. Use it only on networks you may examine.'))),
    h('div.cols', panel(t('Ứng dụng', 'Applications'), null, apps), panel(t('Máy dùng nhiều nhất', 'Busiest addresses'), null, hosts)),
    h('div.wide', panel(t('Cặp máy trao đổi nhiều nhất', 'Busiest conversations'), null, talks), panel(t('Lượt đã lưu', 'Saved captures'), null, files)));
  doing(null, async () => { if (!network.main) await refreshNetwork(); await load(true); });
  return { leave() { alive = false; clearTimeout(timer); chart.destroy(); } };
};

// --- Wi-Fi -------------------------------------------------------------------------

pages.wifi = root => {
  let band = 'all', data = null;
  const adapters = h('div'), list = h('div'), channels = h('div'), note = h('p.soft');
  const quality = n => n.rssi !== null ? Math.max(0, Math.min(100, (n.rssi + 100) * 2)) : n.signal;
  const scan = h('button.main.own', { onclick: () => doing(scan, async () => { scan.textContent = t('Đang quét…', 'Scanning…'); try { await load(true); } finally { scan.textContent = t('Quét Wi-Fi', 'Scan Wi-Fi'); } }) }, t('Quét Wi-Fi', 'Scan Wi-Fi'));
  function paint() {
    const value = (v, unit) => v === null ? '–' : digits(v, 1) + unit;
    adapters.replaceChildren(...(data.adapters.length ? data.adapters.map(a => panel(a.ssid || a.name, h(`span.state.${a.connected ? 'good' : 'idle'}`, mark(a.connected ? 'good' : 'idle'), a.connected ? t('Đã kết nối', 'Connected') : t('Chưa kết nối', 'Not connected')),
      h('dl.facts', [[t('Tín hiệu', 'Signal'), value(a.rssi, ' dBm')], [t('Nhiễu', 'Noise'), value(a.noise, ' dBm')], ['SNR', a.rssi !== null && a.noise !== null ? a.rssi - a.noise + ' dB' : '–'], [t('Tần số', 'Frequency'), value(a.frequency, ' MHz')], [t('Tốc độ gửi', 'Send rate'), value(a.txRate, ' Mb/s')], [t('Tốc độ nhận', 'Receive rate'), value(a.rxRate, ' Mb/s')]].map(([x, y]) => h('div', h('dt', x), h('dd', y)))),
      h('p.soft.small', [a.name, a.bssid, say(a.note)].filter(Boolean).join(', '))))
      : [panel(null, null, empty(t('Máy này không có card Wi-Fi đọc được. Máy ảo thường không thấy card Wi-Fi của máy thật.', 'No readable Wi-Fi adapter here. A virtual machine usually does not see the real one.')))]));
    const shown = data.networks.filter(n => band === 'all' || n.band === band);
    list.replaceChildren(shown.length ? table([t('Tên mạng', 'Network'), t('Tín hiệu', 'Signal'), { num: 'dBm' }, t('Băng tần', 'Band'), { num: t('Kênh', 'Channel') }, 'BSSID'], shown.map(n => [h('span.name', n.ssid || t('(ẩn tên)', '(hidden)'), n.connected ? ' ✓' : ''), h('span.meter', h('i', { color: '--s1', width: (quality(n) || 0) * 1.2 + 'px' })), n.rssi === null ? '–' : String(n.rssi), n.band, String(n.channel || '–'), h('span.soft', n.bssid)]))
      : empty(t('Chưa thấy mạng nào. Bấm Quét Wi-Fi để tìm.', 'No networks yet. Scan to look for some.')));
    const use = new Map();
    for (const n of shown) if (n.channel) { const id = `${n.band}|${n.channel}`; use.set(id, (use.get(id) || 0) + 1); }
    const rows = [...use].map(([id, value]) => ({ id: id.split('|'), value })).sort((a, b) => a.id[0].localeCompare(b.id[0]) || a.id[1] - b.id[1]);
    channels.replaceChildren(rows.length ? bars(rows.map(r => ({ name: t(`Kênh ${r.id[1]}, ${r.id[0]}`, `Channel ${r.id[1]}, ${r.id[0]}`), value: r.value })), v => String(v)) : empty(t('Chưa có dữ liệu.', 'Nothing yet.')));
    note.textContent = say(data.note);
  }
  async function load(fresh) { data = await read('wifi', fresh ? { scan: 1 } : {}); if (root.contains(list)) paint(); }
  root.append(h('div.head', h('h1', 'Wi-Fi'), segments([['all', t('Mọi băng tần', 'All bands')], ['2.4 GHz', '2.4 GHz'], ['5 GHz', '5 GHz'], ['6 GHz', '6 GHz']], band, v => { band = v; if (data) paint(); }, t('Băng tần', 'Band')), scan), adapters, note,
    h('div.wide', panel(t('Mạng trong tầm sóng', 'Networks in range'), null, list), panel(t('Số mạng trên mỗi kênh', 'Networks per channel'), null, channels)));
  doing(null, () => load(false));
  const timer = setInterval(() => load(false).catch(() => {}), 10000);
  return { leave() { clearInterval(timer); } };
};

// --- Diagnose ----------------------------------------------------------------------

let toolTarget = '';
pages.tools = root => {
  let kind = 'ping';
  const kinds = { ping: 'Ping', ports: t('Kiểm tra cổng', 'Check ports'), dns: 'DNS', trace: t('Dò đường', 'Trace'), route: t('Tuyến đi', 'Route'), mac: t('Địa chỉ MAC', 'MAC address') };
  const about = { ping: t('Gửi bốn ping và đo thời gian trả lời.', 'Sends four pings and times the replies.'), ports: t('Thử kết nối tới từng cổng TCP. Chỉ dùng với máy của bạn hoặc máy bạn được phép kiểm tra.', 'Tries to connect to each TCP port. Use it only on computers you may examine.'), dns: t('Hỏi một máy chủ DNS về một tên miền.', 'Asks one DNS server about a name.'), trace: t('Tìm các chặng tới một máy trong mạng nội bộ.', 'Finds the hops to a computer on the local network.'), route: t('Cho biết gói tin tới địa chỉ này đi qua card và cổng mạng nào.', 'Shows which interface and gateway lead to this address.'), mac: t('Tìm địa chỉ phần cứng của một máy trong mạng nội bộ.', 'Finds the hardware address of a computer on the local network.') };
  const target = h('input', { inputmode: 'decimal', value: toolTarget, placeholder: '192.168.1.1', list: 'known' }), known = h('datalist', { id: 'known' }, state.devices.map(d => h('option', { value: d.ip }, d.name)));
  const ports = h('input', { value: commonPorts }), name = h('input', { value: 'example.com' });
  const targetLabel = h('span'), portField = h('label.field.grow', t('Cổng', 'Ports'), ports), nameField = h('label.field.grow', t('Tên miền', 'Name'), name);
  const explain = h('p.soft'), results = h('div.stack'), info = h('div.cols'), go = h('button.main');
  function choose(next) {
    kind = next;
    explain.textContent = about[kind];
    targetLabel.textContent = kind === 'dns' ? t('Máy chủ DNS', 'DNS server') : t('Địa chỉ IPv4', 'IPv4 address');
    if (kind === 'dns' && (!target.value || target.value === toolTarget)) target.value = network.dns.find(a => !a.includes(':')) || '';
    portField.hidden = kind !== 'ports';
    nameField.hidden = kind !== 'dns';
    go.textContent = { ping: 'Ping', ports: t('Kiểm tra cổng', 'Check ports'), dns: t('Hỏi DNS', 'Ask DNS'), trace: t('Dò đường', 'Trace'), route: t('Tìm tuyến', 'Find route'), mac: t('Tìm MAC', 'Find MAC') }[kind];
  }
  function result(r) {
    if (r.replies) {
      const good = r.replies.filter(x => x.rtt !== null && x.status === 'RESPONDING').map(x => x.rtt);
      return [h('p', good.length ? t(`${good.length} trong 4 ping có trả lời, trung bình ${ms(good.reduce((a, b) => a + b, 0) / good.length)}.`, `${good.length} of 4 pings answered, ${ms(good.reduce((a, b) => a + b, 0) / good.length)} on average.`) : t('Không có trả lời. Máy có thể đang tắt hoặc chặn ping.', 'No reply. The computer may be off or block pings.')), h('div.chips', r.replies.map(x => h(`span.chip.${x.status === 'RESPONDING' ? 'good' : 'bad'}`, { title: x.detail }, mark(x.status === 'RESPONDING' ? 'good' : 'bad'), x.status === 'RESPONDING' ? ms(x.rtt) : say(x.status))))];
    }
    if (r.ports) {
      const open = r.ports.filter(p => p.status === 'RESPONDING'), refused = r.ports.filter(p => p.status === 'REFUSED').length;
      return [h('p', open.length ? t(`${open.length} cổng mở trong ${r.ports.length} cổng đã thử.`, `${open.length} of ${r.ports.length} ports are open.`) : t(`Không có cổng nào mở trong ${r.ports.length} cổng đã thử.`, `None of ${r.ports.length} ports is open.`), ' ', h('span.soft', t(`${refused} cổng đóng, còn lại không trả lời.`, `${refused} closed, the rest did not answer.`))), h('div.chips', open.map(serviceChip))];
    }
    return h('pre', r.lines.map(say).join('\n'));
  }
  go.addEventListener('click', e => { e.preventDefault(); run(); });
  const run = () => doing(go, async () => {
    const asked = { kind, target: target.value.trim(), ports: ports.value, name: name.value.trim() };
    toolTarget = asked.target;
    const title = `${kinds[kind]} ${kind === 'dns' ? asked.name + ' @ ' : ''}${asked.target}`;
    const box = panel(title, h('span.soft.small', Charts.full(Date.now())), h('p.soft', t('Đang chạy…', 'Running…')));
    results.prepend(box);
    while (results.children.length > 10) results.lastChild.remove();
    await inScope(async () => {
      try { box.lastChild.replaceWith(h('div.stack', result(await act('tool', asked)))); } catch (x) { box.lastChild.replaceWith(h('p.error', x.message)); if (/^Outside/.test(x.raw || '')) throw x; }
    });
  });
  root.append(h('div.head', h('h1', t('Chẩn đoán', 'Diagnose'))), h('section.panel', segments(Object.entries(kinds), kind, choose, t('Công cụ', 'Tool')), explain,
    h('form.form', { onsubmit: e => { e.preventDefault(); run(); } }, h('label.field.grow', targetLabel, target), known, nameField, portField, go)), results, info);
  choose(kind);
  doing(null, async () => {
    await refreshNetwork();
    const win = state.platform === 'windows';
    info.replaceChildren(panel(t('Kết nối của máy này', 'Connections of this computer'), null, h('dl.facts.plain', [[t('Tên máy', 'Computer'), network.host], ...network.interfaces.map(i => [win ? t('Địa chỉ', 'Address') : i.name, i.cidr.split('/').length > 1 ? `${i.ip}/${i.cidr.split('/')[1]}` : i.ip]), [t('Cổng mạng', 'Gateway'), (network.routes.find(r => r.network === '0.0.0.0/0') || {}).gateway || '–'], ['DNS', network.dns.join(', ') || '–']].map(([a, b]) => h('div', h('dt', a), h('dd', b))))),
      panel(t('Máy gần đây trong mạng nội bộ', 'Computers seen on the local network'), null, network.neighbors.length ? table([t('Địa chỉ', 'Address'), 'MAC', ''], [...network.neighbors].sort((a, b) => byIp(a.ip, b.ip)).slice(0, 100).map(n => [h('span', h('span.name', deviceName(n.ip)), deviceName(n.ip) === n.ip ? null : h('span.soft.small', n.ip)), h('span.soft', n.mac), state.devices.some(d => d.ip === n.ip) ? h('span.soft.small', t('Đã theo dõi', 'Watched')) : h('button', { onclick: () => editDevice({ id: '', name: n.ip, ip: n.ip, ports: [], notes: 'MAC ' + n.mac, enabled: true }) }, t('Theo dõi', 'Watch'))])) : empty(t('Chưa thấy máy nào. Quét mạng ở trang Thiết bị để tìm.', 'None yet. Scan the network on the Devices page.'))));
  });
  return {};
};

// --- Security assistant --------------------------------------------------------------

// The advisor shows one part of its work on each of three pages.
pages.assess = root => pages.advisor(root, 'assess');
pages.investigate = root => pages.advisor(root, 'investigate');
pages.advisor = (root, shown = 'advisor') => {
  const part = (name, view) => { view.dataset.part = name; return view; };
  const body = h('div.stack');
  const side = { observe: t('Quan sát', 'Observe'), defend: t('Phòng thủ', 'Defend'), assess: t('Tìm điểm yếu', 'Assess'), exploit: t('Tấn công thử (chỉ trong lab)', 'Exploit (lab only)') };
  root.append(h('div.head', h('h1', names()[shown])), h('p.soft', shown === 'investigate' ? t('Giữ bằng chứng trước, chỉ chặn sau khi đã phân tích. Eye Horus chỉ hướng dẫn, bạn là người chạy lệnh.', 'Keep evidence first and block only after the analysis. Eye Horus guides; you run the commands.') : t('Chỉ dùng trên hệ thống của bạn hoặc hệ thống bạn được phép kiểm thử bằng văn bản. Eye Horus không tự khai thác.', 'Use only on systems you own or may test with written permission. Eye Horus exploits nothing by itself.')), body);
  doing(null, async () => {
    const data = await read('advisor');
    const asm = await read('asm').catch(() => ({ scanners: [] }));
    const pickText = (o, name) => o[name + (lang === 'vi' ? 'Vi' : 'En')];
    let only = data.tools.some(x => x.installed) ? 'installed' : 'all', search = '';
    const tools = h('div'), count = h('span.soft.small');
    const find = h('input', { type: 'search', placeholder: t('Tìm công cụ', 'Find a tool'), 'aria-label': t('Tìm công cụ', 'Find a tool'), oninput: () => { search = find.value.toLowerCase(); paint(); } });
    function paint() {
      const shown = data.tools.filter(x => (only === 'all' || (only === 'installed' ? x.installed : x.side === only)) && (x.name + pickText(x, 'purpose')).toLowerCase().includes(search));
      count.textContent = t(`${data.tools.filter(x => x.installed).length} trong ${data.tools.length} công cụ đã cài`, `${data.tools.filter(x => x.installed).length} of ${data.tools.length} tools installed`);
      tools.className = 'tools';
      tools.replaceChildren(...shown.map(x => h('details', h('summary', h('b', x.name), ' ', h(`span.chip.${x.installed ? 'good' : 'idle'}`, mark(x.installed ? 'good' : 'idle'), x.installed ? t('Đã cài', 'Installed') : t('Chưa cài', 'Not installed')), ' ', h('span.soft.small', side[x.side])),
        h('div.inside', h('p', pickText(x, 'purpose')), h('div.soft.small', t('Bắt đầu', 'Start with')), copyLine(x.command), !x.installed && x.install ? [h('div.soft.small', t('Cài đặt', 'Install')), copyLine(x.install)] : null, x.side === 'exploit' ? h('p.note', t('Cách phòng: ', 'Defence: '), pickText(x, 'defence')) : null, h('a', { href: x.link, target: '_blank', rel: 'noreferrer noopener' }, t('Tài liệu chính thức', 'Official manual'))))));
      if (!shown.length) tools.replaceChildren(empty(t('Không có công cụ nào khớp.', 'No tool matches.')));
    }
    const levels = { critical: ['bad', t('Nghiêm trọng', 'Critical')], high: ['bad', t('Cao', 'High')], medium: ['warn', t('Trung bình', 'Medium')], low: ['idle', t('Thấp', 'Low')], info: ['idle', t('Thấp', 'Low')] };
    const downloadText = (name, text, type) => { const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: type || 'text/plain' })), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };
    const dossierButton = subject => h('button', { onclick: () => reportDialog('incident', subject, async () => { const r = await read('advisor/incident', { address: subject }); downloadText(`incident-${subject}.md`, lang === 'vi' ? r.markdownVi : r.markdownEn, 'text/markdown'); downloadText(`incident-${subject}.json`, r.dossierJson, 'application/json'); }) }, t('Xuất hồ sơ sự cố', 'Export incident report'));
    const hiddenNote = () => h('p.note', t('Máy này ngoài phạm vi được phép, nên lệnh quét và cách tấn công thử bị ẩn. ', 'This is outside the authorised scope, so scan commands and test attacks are hidden. '), h('a', { href: '#scope' }, t('Khai báo phạm vi', 'Declare the scope')));
    // Evidence packages: hashed files and a custody log that anybody can check later.
    const evidenceList = h('div.stack'), evidenceWho = h('input', { maxlength: 120, 'aria-label': t('Người thực hiện', 'Person') });
    let captures = [];
    const actionNames = { open: t('Mở gói', 'Opened'), collect: t('Thu thập', 'Collected'), note: t('Ghi chú', 'Note'), handover: t('Bàn giao', 'Handed over'), receive: t('Nhận', 'Received'), export: t('Xuất file', 'Exported') };
    function checked(view, r, asked) {
      const fingerprint = h('input', { maxlength: 64, placeholder: t('Dấu vân tay đã ghi ở nơi khác', 'Fingerprint written down elsewhere'), 'aria-label': t('Dấu vân tay', 'Fingerprint'), value: asked || '' });
      const again = h('button', { onclick: () => doing(again, async () => checked(view, await read('evidence/verify', { id: r.id, fingerprint: fingerprint.value.trim().toLowerCase() }), fingerprint.value.trim())) }, t('Đối chiếu', 'Compare'));
      const change = (button, name, values) => doing(button, async () => checked(view, await act(name, { id: r.id, person: evidenceWho.value, ...values })));
      const note = h('input', { maxlength: 2000, placeholder: t('Việc đã làm với bằng chứng', 'What was done with the evidence'), 'aria-label': t('Ghi chú', 'Note') });
      const noteButton = h('button', { onclick: () => change(noteButton, 'evidence/note', { note: note.value }) }, t('Ghi vào nhật ký', 'Add to the log'));
      const pick = h('select', { 'aria-label': t('File bắt gói', 'Capture file') }, captures.map(x => h('option', { value: x }, x)));
      const pickButton = h('button', { onclick: () => change(pickButton, 'evidence/capture', { name: pick.value }) }, t('Thêm file bắt gói', 'Add capture file'));
      const save = h('button', { onclick: () => doing(save, async () => {
        const made = await act('evidence/export', { id: r.id, person: evidenceWho.value });
        const a = h('a', { href: '/api/evidence/file?' + query({ name: made.file }), download: made.file }); document.body.append(a); a.click(); a.remove();
        checked(view, await read('evidence/verify', { id: r.id }));
      }) }, t('Tải gói (.tar)', 'Download package (.tar)'));
      view.replaceChildren(h('div.stack',
        h('div', h(`span.chip.${r.intact ? 'good' : 'bad'}`, mark(r.intact ? 'good' : 'bad'), r.intact ? t('Nguyên vẹn', 'Intact') : t('Không còn nguyên vẹn', 'Not intact'))),
        r.problems.length ? h('ul.reasons', r.problems.map(x => h('li', words(x)))) : null,
        r.warnings.map(x => h('p.soft.small', words(x))),
        h('p', r.awaiting ? t(`Người giao: ${r.holder}. Đang chờ ${r.awaiting} xác nhận nhận.`, `Handed over by ${r.holder}. Waiting for ${r.awaiting}.`) : t(`Người giữ: ${r.holder}`, `Held by: ${r.holder}`)),
        h('div.soft.small', t('Dấu vân tay của gói. Hãy ghi lại ở nơi khác (biên bản, email) để sau này đối chiếu.', 'Fingerprint of the package. Write it down elsewhere (minutes, e-mail) to compare later.')), copyLine(r.fingerprint),
        h('div.form', h('div.grow', fingerprint), again), h('div', r.matchedStep ? h('span.state.good', mark('good'), t(`Khớp bước ${r.matchedStep}/${r.steps.length}`, `Matches step ${r.matchedStep} of ${r.steps.length}`)) : h('span.soft.small', t('Chưa đối chiếu thì chưa loại trừ được việc viết lại cả gói.', 'Until compared, a rewrite of the whole package is not ruled out.'))),
        r.intact ? [h('div.form', h('div.grow', note), noteButton), h('div.form', captures.length ? [pick, pickButton] : null, save)] : null,
        h('details', h('summary', t(`Nhật ký bàn giao (${r.steps.length} bước)`, `Custody log (${r.steps.length} steps)`)), h('div.inside', h('ol.steps', r.steps.map(x => h('li', h('b', actionNames[x.action] || x.action), ' ', h('span', x.time), h('div.soft.small', `${x.person} (${x.account} @ ${x.host})`, x.to ? ` → ${x.to}` : ''), x.item ? [h('div.small', `${x.item} · ${x.size} byte`), h('div.small.hash', `SHA-256 ${x.sha256}`), h('div.soft.small.hash', t('Từ: ', 'From: '), x.from)] : null, x.note ? h('div.small', x.note) : null))))),
        h('div.soft.small.hash', r.folder)));
    }
    const packageView = (id, result) => {
      const view = h('div.stack'), node = h('details', h('summary', h('b', id)), h('div.inside', view));
      if (result) { checked(view, result); node.open = true; }
      node.addEventListener('toggle', () => { if (node.open && !view.childNodes.length) doing(null, async () => checked(view, await read('evidence/verify', { id }))); });
      return node;
    };
    const paintEvidence = async fresh => {
      const r = await read('evidence');
      captures = r.captures;
      if (!evidenceWho.value) evidenceWho.value = r.person;
      evidenceList.replaceChildren(...(r.packages.length ? r.packages.map(id => packageView(id, fresh && fresh.id === id ? fresh : null)) : [empty(t('Chưa có gói nào. Mở một thiết bị ở trên và bấm Tạo gói bằng chứng.', 'No package yet. Open a device above and press Create evidence package.'))]));
    };
    const sealButton = address => { const b = h('button', {}, t('Tạo gói bằng chứng', 'Create evidence package')); b.onclick = () => doing(b, async () => { const r = await act('evidence/create', { address, person: evidenceWho.value }); await paintEvidence(r); toast(t('Đã tạo gói bằng chứng.', 'Evidence package created.')); evidenceList.scrollIntoView({ block: 'center' }); }); return b; };
    doing(null, () => paintEvidence());
    // A tool that is missing is explained once in each list, not at every step.
    const installHint = told => x => x.tool && !x.installed && !told.has(x.tool) && told.add(x.tool) ? [h('span.soft.small', t(`${x.tool} chưa cài.`, `${x.tool} is not installed.`)), x.install ? copyLine(x.install) : null] : null;
    const attackList = attacks => attacks && attacks.length ? (hint => fold(t(`Kiểm thử tấn công (${attacks.length} cách)`, `Test attacks (${attacks.length})`), h('p.soft', t('Chỉ trên hệ thống bạn được phép kiểm thử. Thay <…> bằng giá trị của bạn.', 'Only on systems you are allowed to test. Replace <…> with your own values.')),
      h('ul.reasons', attacks.map(a => h('li', h('div.step', h('span', pickText(a, 'method')), a.command ? copyLine(a.command) : null, hint(a)))))))(installHint(new Set())) : null;
    function caseView(item, opened) {
      const groups = [], hint = installHint(new Set());
      for (const s of item.steps) { const name = pickText(s, 'phase'); if (!groups.length || groups[groups.length - 1].name !== name) groups.push({ name, steps: [] }); groups[groups.length - 1].steps.push(s); }
      const [kind, level] = levels[item.severity], known = deviceName(item.subject), reasons = pickText(item, 'reasons');
      const stage = g => h('li', h('b', g.name), g.steps.map(s => h('div.step', h('span', pickText(s, 'text')), s.command ? copyLine(s.command) : null,
        s.undo ? [h('span.soft.small', t('Lệnh trên thay đổi máy này. Hoàn tác:', 'The command above changes this computer. Undo:')), copyLine(s.undo)] : null, hint(s))));
      return h('details', opened ? { open: '' } : null, h('summary', h(`span.chip.${kind}`, mark(kind), level), ' ', h('b', known === item.subject ? item.subject : `${known} (${item.subject})`), ' ', h('span.soft', reasons[0], reasons.length > 1 ? t(` (và ${reasons.length - 1} vấn đề nữa)`, ` (and ${reasons.length - 1} more)`) : '')),
        h('div.inside', h('h3', t('Vấn đề', 'Problem')), h('ul.reasons', reasons.map((x, i) => h('li', x, proofLine((item.proofs || [])[i])))),
        groups.length ? [h('h3', t('Làm gì tiếp', 'What to do')), h('ol.steps', stage(groups[0])), groups.length > 1 ? fold(t(`Các bước sau: ${groups.slice(1).map(g => g.name).join(', ')}`, `Later steps: ${groups.slice(1).map(g => g.name).join(', ')}`), h('ol.steps', { start: '2' }, groups.slice(1).map(stage))) : null] : null,
        attackList(item.attacks), item.outsideScope ? hiddenNote() : null,
        h('div.actions', dossierButton(item.subject), /^[\d.]+$/.test(item.subject) ? sealButton(item.subject) : null)));
    }
    const suggestHint = installHint(new Set());
    const cases = h('div'), oasmNote = h('div');
    const paintCases = list => cases.replaceChildren(...(list.length ? list.map((x, i) => caseView(x, i === 0)) : [empty(t('Không có cảnh báo, cổng rủi ro hay phát hiện nào cần điều tra.', 'No alert, risky port or finding needs an investigation.'))]));
    const suspect = h('input', { placeholder: '192.168.1.5', inputmode: 'decimal', 'aria-label': t('Địa chỉ nghi ngờ', 'Suspicious address') }), traced = h('div');
    const traceButton = h('button', { onclick: () => doing(traceButton, async () => { try { traced.replaceChildren(caseView((await read('advisor', { trace: suspect.value.trim() })).case, true)); } catch (e) { traced.replaceChildren(h('p.error', e.message)); } }) }, t('Lập các bước', 'Plan the steps'));
    const oasmButton = h('button', { onclick: () => doing(oasmButton, async () => { try { const got = await act('advisor/oasm'); paintCases((await read('advisor')).cases); oasmNote.replaceChildren(h('p.soft', t(`Đã đọc ${got.count} lỗ hổng đang mở và ${got.ports} cổng rủi ro từ OASM.`, `Read ${got.count} open vulnerabilities and ${got.ports} risky ports from OASM.`), got.portsRead ? '' : t(' Khóa chưa có quyền asset.read nên chưa đọc được cổng.', ' The key has no asset.read, so ports were not read.'), got.complete ? '' : t(' Chỉ đọc phần nghiêm trọng nhất.', ' Only the most severe were read.'))); } catch (e) { oasmNote.replaceChildren(h('p.error', e.message)); } }) }, t('Đọc phát hiện từ OASM', 'Read findings from OASM'));
    const sendNote = h('div');
    const sendButton = h('button', { onclick: () => doing(sendButton, async () => { try {
      const plan = await act('advisor/oasm/preview', { lang });
      const go = h('button.main', { onclick: () => doing(go, async () => { try { const sent = await act('advisor/oasm/send'); sendNote.replaceChildren(h('p.soft', t(`Đã gửi: ${sent.created} mục mới, ${sent.updated} mục cập nhật, ${sent.rejected} mục đã bị từ chối trước đó. Vào OASM để duyệt.`, `Sent: ${sent.created} new, ${sent.updated} updated, ${sent.rejected} rejected earlier. Review them in OASM.`))); } catch (e) { sendNote.replaceChildren(h('p.error', e.message)); } }) }, t(`Gửi ${plan.count} mục`, `Send ${plan.count}`));
      sendNote.replaceChildren(h('p.note', t(`Những dòng dưới đây, gồm địa chỉ nội bộ, sẽ được gửi sang OASM và gắn vào ${plan.host}. Mất khoảng một giây cho mỗi mục.`, `The lines below, with local addresses, will be sent to OASM and attached to ${plan.host}. Each one takes about a second.`)), h('pre', plan.lines.join('\n')), plan.count ? h('div.row', go, h('button', { onclick: () => sendNote.replaceChildren() }, t('Không gửi', 'Do not send'))) : null);
    } catch (e) { sendNote.replaceChildren(h('p.error', e.message)); } }) }, t('Gửi cảnh báo sang OASM', 'Send alerts to OASM'));
    paintCases(data.cases);
    const question = h('textarea', { rows: '3', maxlength: '4000', 'aria-label': t('Câu hỏi', 'Question'), placeholder: t('Ví dụ: Cổng 445 đang mở, tôi nên kiểm thử và khóa lại thế nào?', 'e.g. Port 445 is open — how should I test and lock it down?') });
    const chatLog = h('div.stack'), chatHistory = [];
    const addTurn = (role, text) => { chatLog.append(h(`div.advice`, h('b', role === 'user' ? t('Bạn', 'You') : t('Trợ lý', 'Assistant')), h('pre', text))); chatLog.scrollTop = chatLog.scrollHeight; };
    const ask = h('button.main', { onclick: () => doing(ask, async () => {
      const q = question.value.trim();
      if (!q) return;
      addTurn('user', q); question.value = '';
      const thinking = h('p.soft', t('Đang hỏi…', 'Asking…')); chatLog.append(thinking);
      try {
        const r = await act('advisor/ask', { question: q, history: JSON.stringify(chatHistory.slice(-12)) });
        thinking.remove(); addTurn('assistant', r.answer);
        chatHistory.push({ role: 'user', text: q }, { role: 'assistant', text: r.answer });
      } catch (e) { thinking.remove(); chatLog.append(h('p.error', e.message)); }
    }) }, t('Gửi', 'Send'));
    const chatClear = h('button', { onclick: () => { chatHistory.length = 0; chatLog.replaceChildren(); } }, t('Xóa hội thoại', 'Clear chat'));
    const planTarget = h('input', { autocapitalize: 'none', spellcheck: 'false', 'aria-label': t('Mục tiêu cần lập kế hoạch', 'Target to plan for'), placeholder: t('Ví dụ: 192.168.1.66 (máy bạn được phép kiểm thử)', 'e.g. 192.168.1.66 (a host you are allowed to test)') });
    const planButton = h('button.main', { onclick: () => doing(planButton, () => inScope(async () => {
      const scope = planTarget.value.trim();
      if (!scope) return;
      addTurn('user', t(`Lập kế hoạch pentest cho: ${scope}`, `Plan a pentest for: ${scope}`));
      const thinking = h('p.soft', t('Đang lập kế hoạch…', 'Planning…')); chatLog.append(thinking);
      try {
        const r = await act('advisor/plan', { scope, history: JSON.stringify(chatHistory.slice(-12)) });
        thinking.remove(); addTurn('assistant', r.answer);
        chatHistory.push({ role: 'user', text: t(`Lập kế hoạch pentest cho: ${scope}`, `Plan a pentest for: ${scope}`) }, { role: 'assistant', text: r.answer });
      } catch (e) { thinking.remove(); chatLog.append(h('p.error', e.message)); if (/^Outside/.test(e.raw || '')) throw e; }
    })) }, t('Lập kế hoạch', 'Plan'));
    const asmTarget = h('input', { placeholder: '192.168.1.66', autocapitalize: 'none', spellcheck: 'false', 'aria-label': t('Máy hoặc dải cần quét', 'Target host or range') });
    const asmResult = h('div');
    const asmScanners = asm.scanners || [];
    const asmHave = asmScanners.filter(x => x.installed).map(x => x.name);
    const asmMiss = asmScanners.filter(x => !x.installed);
    const asmStatus = asmScanners.length
      ? h('div.soft.small', t(`Bộ quét đã cài: ${asmHave.length ? asmHave.join(', ') : 'chưa có'}.`, `Scanners installed: ${asmHave.length ? asmHave.join(', ') : 'none'}.`),
          asmMiss.length ? ' ' + t(`Chưa cài: ${asmMiss.map(x => x.name).join(', ')} (sudo apt install ${asmMiss.map(x => x.package).join(' ')}).`, `Not installed: ${asmMiss.map(x => x.name).join(', ')} (sudo apt install ${asmMiss.map(x => x.package).join(' ')}).`) : '')
      : h('div.soft.small', t('Bản build này không có phần quét.', 'This build has no scanning part.'));
    const asmButton = h('button.main', { onclick: () => doing(asmButton, () => inScope(async () => {
      const target = asmTarget.value.trim();
      if (!target) { asmResult.replaceChildren(h('p.error', t('Nhập một máy hoặc dải để quét.', 'Enter a host or range to scan.'))); return; }
      asmResult.replaceChildren(h('p.soft', t('Đang quét… có thể mất một lúc tùy mạng.', 'Scanning… this can take a while depending on the network.')));
      try {
        const r = await act('asm/scan', { target });
        const head = h('p.soft', t(`Đã quét ${r.target}: ${r.services} cổng mở, ${r.findings} lỗ hổng. Chi tiết và gợi ý tấn công bên dưới.`, `Scanned ${r.target}: ${r.services} open ports, ${r.findings} vulnerabilities. Detail and attack advice below.`));
        // Steps exist for one address; for a network each machine found has its own case.
        const all = (await read('advisor')).cases;
        asmResult.replaceChildren(head, ...(/^\d+(\.\d+){3}$/.test(target) ? [caseView((await read('advisor', { trace: target })).case, true)] : all.map(x => caseView(x))));
        paintCases(all);
      } catch (e) { asmResult.replaceChildren(h('p.error', e.message)); if (/^Outside/.test(e.raw || '')) throw e; }
    })) }, t('Quét máy này', 'Scan this target'));
    const ztResult = h('div');
    const renderZt = rep => {
      if (!rep.findings.length) { ztResult.replaceChildren(h('p.soft', rep.ports ? t(`Chưa thấy vi phạm nào trong ${rep.hosts} máy, ${rep.ports} cổng mở đã thấy (${rep.score}/100). Phần chưa quét thì chưa được tính.`, `No violation in the ${rep.hosts} devices and ${rep.ports} open ports seen (${rep.score}/100). What was not scanned does not count.`) : t('Chưa có dữ liệu để chấm. Hãy quét một máy ở trên trước.', 'Nothing to score yet. Scan a device above first.'))); return; }
      const kind = rep.score >= 80 ? 'good' : rep.score >= 50 ? 'warn' : 'bad';
      ztResult.replaceChildren(
        h('div.row', h(`span.chip.${kind}`, mark(kind), t(`Điểm Zero Trust: ${rep.score}/100`, `Zero Trust score: ${rep.score}/100`))),
        h('p.soft.small', t(`Chấm trên những gì đã thấy: ${rep.hosts} máy, ${rep.ports} cổng mở. Phần chưa quét thì chưa được tính.`, `Scored on what was seen: ${rep.hosts} devices, ${rep.ports} open ports. What was not scanned does not count.`)),
        ...rep.findings.map((f, i) => { const [k, level] = levels[f.severity]; return h('details', i === 0 ? { open: '' } : null,
          h('summary', h(`span.chip.${k}`, mark(k), level), ' ', h('b', f.subject), ' ', h('span.soft', pickText(f, 'reason'))),
          h('div.inside', h('p.soft.small', t('Nguyên tắc: ', 'Principle: '), pickText(f, 'principle')), proofLine(f.proof),
            h('p', h('b', t('Làm gì tiếp: ', 'What to do: ')), pickText(f, 'fix')),
            f.outsideScope ? hiddenNote() : null, attackList(f.attacks))); }),
        ...(rep.pathsEn && rep.pathsEn.length) ? [h('h3', t('Đường tấn công có thể có (suy đoán từ cổng mở, chưa kiểm tra)', 'Possible attack paths (a guess from open ports, not tested)')), h('ul.reasons', (lang === 'vi' ? rep.pathsVi : rep.pathsEn).map(p => h('li', p)))] : []);
    };
    const ztButton = h('button', { onclick: () => doing(ztButton, async () => { try { renderZt(await read('advisor/zerotrust')); } catch (e) { ztResult.replaceChildren(h('p.error', e.message)); } }) }, t('Chấm điểm', 'Score it'));
    body.replaceChildren(
      part('assess', panel(t('Quét máy mục tiêu', 'Scan a target machine'), null,
        h('p.soft', t('Tìm cổng mở và lỗ hổng bằng các bộ quét đã cài (nmap, naabu, nuclei).', 'Finds open ports and vulnerabilities with the installed scanners (nmap, naabu, nuclei).')),
        asmStatus,
        h('div.form', h('div.grow', h('label', t('Máy hoặc dải cần quét', 'Target host or range'), asmTarget)), asmButton),
        asmResult)),
      part('assess', panel(t('Đánh giá Zero Trust', 'Zero Trust review'), h('button', { onclick: () => reportDialog('zerotrust') }, t('Xuất báo cáo', 'Export report')),
        h('p.soft', t('Tìm chỗ mạng đang tin ngầm: dịch vụ ai cũng tới được, mật khẩu đi dạng đọc được, quyền quá rộng. Dựa trên kết quả quét đã có.', 'Finds where the network trusts without checking: services anybody can reach, passwords in clear text, rights that are too wide. Based on the scans so far.')),
        h('div.row', ztButton), ztResult)),
      part('investigate', panel(t('Máy cần điều tra, gấp nhất trước', 'Devices to investigate, most urgent first'), data.oasm ? h('div.row', oasmButton, data.oasmReports ? sendButton : null) : null, oasmNote, sendNote, cases,
        h('div.form', h('div.grow', h('label', t('Nghi ngờ một địa chỉ khác?', 'Suspicious of another address?'), suspect)), traceButton), traced,
        data.oasm ? null : h('p.soft.small', data.oasmBuilt ? t('Có máy chủ OASM? Đặt EYE_HORUS_OASM_URL và EYE_HORUS_OASM_KEY rồi mở lại Eye Horus để đưa lỗ hổng vào đây. Xem docs/TOOL_ASSISTANT_VI.md.', 'Have an OASM server? Set EYE_HORUS_OASM_URL and EYE_HORUS_OASM_KEY and start Eye Horus again to include its vulnerabilities. See docs/TOOL_ASSISTANT_VI.md.') : t('Bản build này không đọc được OASM. Các gói cài sẵn có phần này.', 'This build cannot read OASM. The ready-made packages can.')))),
      part('investigate', panel(t('Gói bằng chứng', 'Evidence packages'), null, h('p.soft', t('Niêm phong bằng chứng bằng mã băm SHA-256 và nhật ký bàn giao, để sau này chứng minh không ai sửa.', 'Seals evidence with SHA-256 hashes and a custody log, to prove later that nobody changed it.')),
        h('div.form', h('div.grow', h('label', t('Người thực hiện', 'Person'), evidenceWho))), evidenceList, h('p.soft.small', t('Bàn giao, nhận và thêm file khác: xem docs/EVIDENCE_VI.md.', 'Handing over, receiving and adding other files: see docs/EVIDENCE_VI.md.')))),
      panel(t('Gợi ý theo mạng của bạn', 'Suggestions for your network'), h('span.soft.small', data.system), h('p.soft', t(`Dựa trên công cụ tìm thấy trên máy này (${data.tools.filter(x => x.installed).length} trong ${data.tools.length}), cổng đang mở và cảnh báo đã ghi.`, `Based on the tools found on this computer (${data.tools.filter(x => x.installed).length} of ${data.tools.length}), the open ports and the alerts on record.`)), data.suggestions.length ? h('div', data.suggestions.map(x => h('div.advice', h('b', pickText(x, 'reason')), x.proof ? proofLine(x.proof) : null, h('span', pickText(x, 'action')), x.command ? copyLine(x.command) : null, suggestHint(x)))) : empty(t('Chưa có gợi ý. Thêm cổng cần theo dõi cho thiết bị rồi kiểm tra một lượt.', 'No suggestions yet. Add ports to your devices and run a check.'))),
      panel(t('Hỏi AI (trợ lý bảo mật)', 'Ask AI (security assistant)'), null, data.ai ? [
          h('p.soft', data.aiLocal
            ? t(`Trợ lý đọc những gì Eye Horus thấy (công cụ đã cài, cổng mở, lỗ hổng, CVE, cảnh báo, kết quả quét) để tư vấn theo từng tình huống. Chạy miễn phí bằng model cục bộ ${data.aiModel} qua Ollama — dữ liệu không rời khỏi máy này, không cần khóa. Không tự chạy công cụ.`, `The assistant reads what Eye Horus found (installed tools, open ports, vulnerabilities, CVEs, alerts, scan results) to advise per situation. Running free on the local model ${data.aiModel} via Ollama — data never leaves this machine, no key needed. It runs no tool.`)
            : t(`Trợ lý đọc những gì Eye Horus thấy (công cụ đã cài, cổng mở, lỗ hổng, CVE, cảnh báo, kết quả quét) để tư vấn theo từng tình huống. Qua ${data.aiProvider}, model ${data.aiModel}. Không kèm địa chỉ hay tên thiết bị; không tự chạy công cụ.`, `The assistant reads what Eye Horus found (installed tools, open ports, vulnerabilities, CVEs, alerts, scan results) to advise per situation. Via ${data.aiProvider}, model ${data.aiModel}. No addresses or device names are sent; it runs no tool.`)),
          chatLog, question, h('div.row', ask, chatClear),
          h('p.soft.small', t('Hoặc để trợ lý lập kế hoạch pentest từng bước cho một mục tiêu bạn được phép kiểm thử. Mỗi bước có lệnh cụ thể, nhưng bạn là người bấm chạy — phần mềm không tự chạy.', 'Or let the assistant plan a step-by-step pentest for a target you are allowed to test. Each step has a command, but you run it — the software never does.')),
          h('div.form', h('div.grow', h('label', t('Mục tiêu cần lập kế hoạch', 'Target to plan for'), planTarget)), planButton)]
        : !data.aiBuilt ? h('p.soft', t('Bản build này không có phần hỏi AI. Các gói cài sẵn có phần này.', 'This build has no AI part. The ready-made packages include it.'))
        : data.aiLocal ? [
            h('p.soft', t('Trợ lý AI miễn phí, chạy ngay trên máy bạn — chưa thấy model cục bộ. Cài Ollama rồi tải một model mở (một lần, không cần khóa, không tốn tiền, dữ liệu không rời máy). Eye Horus tự phát hiện sau đó.', 'A free AI assistant that runs on your own machine — no local model found yet. Install Ollama and pull one open model (once, no key, no cost, data stays on your machine). Eye Horus then finds it automatically.')),
            h('pre', 'curl -fsSL https://ollama.com/install.sh | sh\nollama pull llama3.1'),
            h('p.soft', t('Muốn dùng model khác thì đặt EYE_HORUS_AI_MODEL (ví dụ qwen2.5 hoặc mistral). Nếu thích nhà cung cấp trả phí, đặt EYE_HORUS_AI_PROVIDER=anthropic hoặc openai cùng khóa. Phần gợi ý theo quy tắc ở trên vẫn chạy không cần AI.', 'To use a different model set EYE_HORUS_AI_MODEL (e.g. qwen2.5 or mistral). Prefer a paid provider? Set EYE_HORUS_AI_PROVIDER=anthropic or openai with a key. The rule-based advice above works with no AI at all.'))]
        : h('p.soft', t(`Đang tắt. Đặt model vào EYE_HORUS_AI_MODEL và khóa vào ${data.aiKeyName} (nhà cung cấp ở EYE_HORUS_AI_PROVIDER: anthropic hoặc openai; endpoint tùy chọn ở EYE_HORUS_AI_URL), hoặc bỏ trống để dùng model Ollama cục bộ miễn phí. Xem docs/TOOL_ASSISTANT_VI.md.`, `Off. Set a model in EYE_HORUS_AI_MODEL and a key in ${data.aiKeyName} (provider in EYE_HORUS_AI_PROVIDER: anthropic or openai; optional endpoint in EYE_HORUS_AI_URL), or leave it unset to use a free local Ollama model. See docs/TOOL_ASSISTANT_VI.md.`))),
      panel(t('Công cụ', 'Tools'), count, h('div.form', h('div.grow', find), segments([['all', t('Tất cả', 'All')], ['installed', t('Đã cài', 'Installed')], ['observe', side.observe], ['defend', side.defend], ['assess', side.assess], ['exploit', t('Tấn công thử', 'Exploit')]], only, v => { only = v; paint(); }, t('Lọc', 'Filter'))), tools));
    for (const view of [...body.children]) if ((view.dataset.part || 'advisor') !== shown) view.remove();
    paint();
  });
  return {};
};

// --- What may be scanned, and who did what ---------------------------------------------

pages.scope = root => {
  const own = h('div'), log = h('div'), seal = h('div');
  const target = h('input', { placeholder: '192.168.1.0/24', autocapitalize: 'none', spellcheck: 'false' }), note = h('input', { maxlength: '300', placeholder: t('Ví dụ: mạng nhà tôi; hợp đồng số 12 với công ty A', 'e.g. my home network; contract 12 with company A') });
  let only = 'all', entries = [];
  const load = async () => {
    const [scope, audit] = await Promise.all([read('scope'), read('audit', { lang })]);
    own.replaceChildren(scope.damaged ? h('p.error', say('scope.json cannot be read')) : scope.entries.length
      ? table([t('Mục tiêu', 'Target'), t('Ai cho phép', 'Permission'), t('Người khai báo', 'Declared by'), t('Lúc', 'When'), ''], scope.entries.map(x => [h('b', x.target), x.note || h('span.soft', t('không ghi', 'not written')), x.by, when(x.added),
          h('button', { onclick: () => confirmThen(t(`Xóa ${x.target} khỏi phạm vi? Từ đó mọi lượt quét tới đó bị chặn.`, `Remove ${x.target} from the scope? Scans of it are blocked from then on.`), () => doing(null, async () => { await act('scope/remove', { target: x.target }); await load(); }), t('Xóa', 'Remove')) }, t('Xóa', 'Remove'))]))
      : empty(t('Chưa khai báo phạm vi nào, nên mọi lượt quét đang bị chặn.', 'Nothing is declared yet, so every scan is blocked.')),
    scope.networks.length ? h('div.row', h('span.soft.small', t('Mạng máy này đang nối:', 'Networks of this computer:')), ' ', scope.networks.map(n => h('button', { onclick: () => { target.value = n; note.focus(); } }, n))) : null);
    entries = audit.entries;
    const kind = audit.intact ? 'good' : 'bad';
    seal.replaceChildren(h('div.row', h(`span.state.${kind}`, mark(kind), audit.intact ? t(`Nhật ký nguyên vẹn, ${audit.count} dòng`, `The log is intact, ${audit.count} entries`) : t('Nhật ký đã bị thay đổi: ', 'The log was changed: ') + audit.problem)),
      ...audit.seal ? [h('p.soft.small', t('Dấu niêm của dòng mới nhất. Chép ra nơi khác (email, sổ tay) để sau này chứng minh nhật ký không bị viết lại.', 'The seal of the newest entry. Keep it elsewhere (mail, notebook) to prove later that the log was not rewritten.')), copyLine(audit.seal)] : []);
    paint();
  };
  const colors = { started: 'idle', done: 'good', failed: 'warn', blocked: 'bad' };
  const sources = { cli: t('dòng lệnh', 'command line'), gui: t('giao diện', 'interface'), terminal: 'terminal' };
  function paint() {
    const rows = entries.filter(x => only === 'all' || x.state === 'blocked');
    log.replaceChildren(rows.length ? table([t('Lúc', 'When'), t('Ai', 'Who'), t('Việc', 'Action'), t('Mục tiêu', 'Target'), t('Kết quả', 'Result'), t('Chi tiết', 'Detail')], rows.map(x => [when(x.time), h('span', { title: x.host }, `${x.user}, ${sources[x.via] || x.via}`), x.action, x.target, h(`span.chip.${colors[x.state] || 'idle'}`, mark(colors[x.state] || 'idle'), x.result), say(x.detail)])) : empty(t('Chưa có dòng nào.', 'No entries yet.')));
  }
  const add = h('button.main', t('Thêm vào phạm vi', 'Add to the scope'));
  root.append(h('div.head', h('h1', names().scope), h('a.button', { href: '/api/export?name=audit' }, t('Tải nhật ký CSV', 'Download log as CSV')), h('a.button', { href: '/api/export?name=audit-log' }, t('Tải bản gốc có hash', 'Download original with hashes'))),
    panel(t('Phạm vi được phép quét', 'Authorised scope'), null, h('p.soft', t('Eye Horus chỉ quét, lập kế hoạch pentest và gợi ý tấn công cho các mục tiêu trong bảng này. Mọi thứ khác bị chặn và ghi lại. Chỉ khai báo máy của bạn hoặc máy mà chủ sở hữu cho phép bằng văn bản.', 'Eye Horus scans, plans pentests and suggests attacks only for the targets in this table. Everything else is blocked and logged. Declare only what is yours or what its owner allowed in writing.')), own,
      h('form.form', { onsubmit: e => { e.preventDefault(); doing(add, async () => { await act('scope/add', { target: target.value.trim(), note: note.value.trim() }); target.value = note.value = ''; await load(); }); } },
        h('label.field', t('IP, dải hoặc tên máy', 'Address, network or host name'), target), h('div.grow', h('label.field', t('Ai cho phép, văn bản nào', 'Who gave permission, which document'), note)), add)),
    panel(t('Nhật ký: ai làm gì, khi nào', 'Log: who did what, and when'), segments([['all', t('Tất cả', 'All')], ['blocked', t('Bị chặn', 'Blocked')]], only, v => { only = v; paint(); }, t('Lọc', 'Filter')), seal, log));
  doing(null, load);
  return {};
};

// --- Online viewing -----------------------------------------------------------------

const shareStates = {
  off: ['idle', 'Đang tắt', 'Off'], starting: ['warn', 'Đang nối với Cloudflare…', 'Connecting to Cloudflare…'],
  online: ['good', 'Đang online', 'Online'], ended: ['bad', 'cloudflared đã dừng', 'cloudflared stopped'],
  service: ['warn', 'Đang chờ cloudflared trên máy này', 'Waiting for cloudflared on this computer'],
};
pages.online = root => {
  let data = null, mode = null, forget = false;
  const status = h('div.stack'), setup = h('div.stack'), people = h('div');
  const hostname = h('input', { placeholder: 'eye.example.com', autocapitalize: 'none', spellcheck: 'false' });
  const token = h('input', { type: 'password', autocomplete: 'off', placeholder: 'eyJ…' });
  const person = h('input', { maxlength: 60, placeholder: t('Ví dụ: Minh', 'For example: Minh') });
  const change = (button, name, values) => doing(button, async () => { await act('share/' + name, values); await load(); });
  const link = text => h('a', { href: text, target: '_blank', rel: 'noopener noreferrer' }, text);
  function paintStatus() {
    const [kind, vi, en] = shareStates[data.state];
    status.replaceChildren(h('div.head', h(`span.state.${kind}`, mark(kind), h('b', t(vi, en))),
      data.state === 'off' ? null : h('button.risk', { onclick: e => change(e.target, 'stop') }, t('Tắt xem online', 'Turn off online viewing'))),
    ...[data.url ? [copyLine(data.url), data.state === 'online' ? h('p.soft', t('Link mới có thể cần một phút mới mở được. Người mở link phải nhập mã mời.', 'A new link may need a minute before it opens. Whoever opens it has to enter an invitation code.')) : null] : null,
      data.problem ? h('p.error', say(data.problem)) : null,
      data.state !== 'off' && !data.guests.length ? h('p.note', t('Chưa mời ai nên chưa ai xem được, kể cả bạn. Hãy thêm người ở dưới.', 'Nobody is invited yet, so nobody can watch, not even you. Add people below.')) : null].flat().filter(Boolean));
  }
  const installHelp = () => {
    const [where, command] = state.platform === 'windows' ? ['PowerShell', 'winget install --id Cloudflare.cloudflared'] : state.platform === 'macos' ? ['Terminal', 'brew install cloudflared']
      : ['Terminal', 'curl -fLo /tmp/cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$(dpkg --print-architecture).deb && sudo dpkg -i /tmp/cloudflared.deb'];
    return h('div.note.stack', h('p', t(`Cần cài cloudflared, chương trình miễn phí của Cloudflare. Chạy lệnh này trong ${where}:`, `This needs cloudflared, a free program by Cloudflare. Run this in ${where}:`)), copyLine(command),
      h('p.soft.small', t('Cài xong thì nút bên dưới dùng được. Hệ điều hành khác: ', 'The button below works once it is installed. Other systems: '), link('https://developers.cloudflare.com/tunnel/downloads/')));
  };
  const step = (...text) => h('li', ...text);
  function paintSetup() {
    const go = h('button.main', { disabled: !data.installed && !(mode === 'own' && !token.value.trim() && (!data.token || forget)), onclick: () => change(go, 'start', mode === 'own' ? { domain: 1, hostname: hostname.value, token: token.value, keep: forget ? 0 : 1 } : {}) },
      data.state === 'off' ? t('Bật xem online', 'Turn on online viewing') : t('Tắt và bật lại', 'Turn off and on again'));
    setup.replaceChildren(segments([['quick', t('Link tạm thời', 'Temporary link')], ['own', t('Tên miền của tôi', 'My own domain')]], mode, v => { mode = v; paintSetup(); }, t('Cách nối', 'Kind of address')),
      data.installed ? '' : installHelp(),
      ...(mode === 'quick' ? [h('p.soft', t('Không cần tài khoản hay tên miền. Mỗi lần bật, link đổi sang địa chỉ mới, và Cloudflare không cam kết link luôn chạy. Hợp để dùng thử hoặc xem trong lúc máy này đang mở.', 'Needs no account or domain. The link changes each time you turn it on, and Cloudflare does not promise that it stays up. Good for a try or for watching while this computer is on.'))]
        : [h('p.soft', t('Địa chỉ cố định. Tên miền phải nằm trong tài khoản Cloudflare của bạn. Eye Horus tự bật lại phần này mỗi lần mở, cho đến khi bạn tắt.', 'An address that stays. The domain has to be in your Cloudflare account. Eye Horus turns this on again at each start until you turn it off.')),
          h('ol.steps',
            step(t('Mở ', 'Open '), link('https://dash.cloudflare.com/'), t(', vào Networking > Tunnels, bấm Create Tunnel, đặt tên rồi tạo.', ', go to Networking > Tunnels, choose Create Tunnel, name it and create it.')),
            step(t('Cloudflare hiện một lệnh cài đặt. Không cần chạy lệnh đó: chép cả lệnh và dán vào ô Token bên dưới.', 'Cloudflare shows an install command. You need not run it: copy the whole command and paste it into Token below.')),
            step(t('Trong tunnel, bấm Add route, chọn Published application. Hostname là địa chỉ bạn muốn, Service URL là:', 'In the tunnel, choose Add route and Published application. Hostname is the address you want, Service URL is:'), copyLine('http://127.0.0.1:' + data.port)),
            step(t('Nhập địa chỉ đó vào đây rồi bấm bật.', 'Enter that address here and turn it on.'))),
          h('div.pair', h('label.field', t('Địa chỉ', 'Address'), hostname), h('label.field', t('Token (trống nếu cloudflared đã chạy như dịch vụ)', 'Token (empty if cloudflared runs as a service)'), token)),
          data.token && !forget ? h('p.soft.small', t('Máy này đã lưu token, để trống ô Token là dùng lại. ', 'This computer has stored the token; leave Token empty to use it again. '), h('button.link', { onclick: () => { forget = true; paintSetup(); } }, t('Không dùng token đó nữa', 'Stop using that token'))) : null]).filter(Boolean),
      h('div.actions', go));
  }
  function paintPeople() {
    people.replaceChildren(data.guests.length ? table([t('Người được mời', 'Invited'), t('Mã mời', 'Invitation code'), t('Xem lần cuối', 'Last viewed'), ''], data.guests.map(g => [h('span.name', g.name), h('code', g.code),
      g.watching ? h('span.state.good', mark('good'), t('đang xem', 'watching')) : g.seen ? Charts.full(g.seen) : t('chưa xem lần nào', 'never'),
      h('div.actions.end', h('button', { onclick: async e => { const text = (data.url ? data.url + '\n' : '') + t('Mã mời: ', 'Invitation code: ') + g.code; try { await navigator.clipboard.writeText(text); toast(t('Đã chép lời mời.', 'Invitation copied.')); } catch { toast(text); } } }, t('Chép lời mời', 'Copy invitation')),
        h('button.risk', { onclick: () => confirmThen(t(`Thu hồi mã của ${g.name}? Người này không xem được nữa.`, `Withdraw the code of ${g.name}? They can no longer watch.`), () => change(null, 'remove', { code: g.code }), t('Thu hồi', 'Withdraw')) }, t('Thu hồi', 'Withdraw')))]))
      : empty(t('Chưa mời ai.', 'Nobody invited yet.')));
  }
  const show = next => {
    const before = data;
    data = next;
    if (mode === null) { mode = data.domain ? 'own' : 'quick'; hostname.value = data.hostname; }
    const differs = pick => !before || JSON.stringify(pick(before)) !== JSON.stringify(pick(data));
    if (differs(d => [d.state, d.url, d.problem, d.guests.length])) paintStatus();
    if (differs(d => [d.state, d.installed, d.token])) paintSetup();
    if (differs(d => [d.guests, d.url])) paintPeople();
  };
  const load = async () => { const next = await read('share'); if (root.contains(status)) show(next); };
  token.addEventListener('input', () => { if (!data.installed) paintSetup(), token.focus(); });
  root.append(h('div.head', h('h1', t('Xem online', 'Online viewing'))), panel(null, null, status),
    panel(t('Người được mời', 'Invited people'), null, people, h('form.form', { onsubmit: e => { e.preventDefault(); change(e.submitter, 'invite', { name: person.value }).then(() => { person.value = ''; }); } }, h('label.field', t('Tên', 'Name'), person), h('button', t('Mời', 'Invite'))),
      h('p.soft.small', t('Người được mời thấy lưu lượng, thiết bị, cảnh báo, sơ đồ mạng và Wi-Fi. Họ không quét, không bắt gói, không sửa được gì và không thấy ghi chú, file PCAP hay địa chỉ MAC của các máy.', 'Invited people see traffic, devices, alerts, the network map and Wi-Fi. They cannot scan, capture or change anything, and do not see notes, PCAP files or the MAC addresses of computers.'))),
    panel(t('Cách nối với Cloudflare', 'How to connect to Cloudflare'), null, setup));
  doing(null, load);
  const timer = setInterval(() => load().catch(() => {}), 2000);
  return { leave() { clearInterval(timer); } };
};

// --- Start -------------------------------------------------------------------------

document.documentElement.dataset.theme = store.get('theme', matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
if (location.search) history.replaceState(null, '', '/' + location.hash);
buildFrame();
addEventListener('hashchange', () => { if (dialog.open) dialog.close(); openPage(); });
(async () => {
  await refreshState(true);
  openPage();
  const loop = async () => { if (!stopped || connected) await refreshState(); setTimeout(loop, connected ? beat : 3000); };
  setTimeout(loop, beat);
})();
