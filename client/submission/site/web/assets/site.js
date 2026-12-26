/* TunP2P 作品站交互：在线演示（示例数据）、截图画廊、提示条。原生 JS，无依赖。 */
(() => {
  "use strict";
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  /* ---------------- 提示条 ---------------- */
  const toastHost = $("#toast-host");
  function toast(text, kind) {
    const el = document.createElement("div");
    el.className = "toast";
    el.style.borderLeftColor = kind === "err" ? "var(--danger)" : kind === "warn" ? "var(--warn)" : "var(--site-accent)";
    el.textContent = text;
    toastHost.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  /* ---------------- 截图画廊 ---------------- */
  const SHOTS = [
    ["01-login.png", "客户端登录页：账号由站长发放，没有注册入口"],
    ["02-connect-idle.png", "连接页：创建 / 加入房间与一键诊断"],
    ["03-create-room.png", "创建房间：网段、人数上限与 PSK"],
    ["04-invite.png", "建房成功后的邀请码"],
    ["05-connect-live.png", "已连接：P2P 直连链路与本机信息（敏感值已打码）"],
    ["06-members.png", "成员页：角色、直连 / 中继与延迟"],
    ["07-files.png", "文件共享：只读 / 可写与映射盘符"],
    ["08-games.png", "游戏预设：协议与端口规则"],
    ["09-settings.png", "设置页：托盘、自启与日志"],
    ["10-diag-running.png", "一键诊断进行中：骨架先摊开，逐行填结果"],
    ["11-diag-done.png", "诊断结果：九项逐条给出结论与建议"],
    ["12-admin-login.png", "网页后台登录：算式人机验证"],
    ["13-admin-live.png", "后台实时状态：在线会话与协议版本"],
    ["14-admin-accounts.png", "后台账号管理：建号、改名、停用、删除"],
    ["15-admin-settings.png", "后台设置：改用户名与口令"],
  ];
  const grid = $("#shot-grid");
  const lb = $("#lightbox"), lbImg = $("#lb-img"), lbCap = $("#lb-cap");
  SHOTS.forEach(([file, cap]) => {
    const fig = document.createElement("figure");
    fig.className = "shot";
    fig.tabIndex = 0;
    fig.setAttribute("role", "button");
    fig.setAttribute("aria-label", "放大查看：" + cap);
    fig.innerHTML = `<img src="assets/shots/${file}" alt="${esc(cap)}" loading="lazy">` +
      `<figcaption>${esc(cap)}</figcaption>`;
    const open = () => {
      lbImg.src = "assets/shots/" + file;
      lbImg.alt = cap;
      lbCap.textContent = cap;
      lb.hidden = false;
      $("#lb-close").focus();
    };
    fig.addEventListener("click", open);
    fig.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    grid.appendChild(fig);
  });
  const closeLb = () => { lb.hidden = true; lbImg.src = ""; };
  $("#lb-close").addEventListener("click", closeLb);
  lb.addEventListener("click", (e) => { if (e.target === lb) closeLb(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !lb.hidden) closeLb(); });

  /* ---------------- 在线演示 ---------------- */
  const DIAG_ROWS = [
    ["管理员权限", "pass", "进程令牌为管理员，wintun 与共享可操作"],
    ["wintun 驱动", "pass", "驱动已加载，版本 0.14"],
    ["虚拟网卡与地址", "pass", "TUN 10.20.30.1/24，MTU 1420"],
    ["UDP 出站", "pass", "STUN 反射地址可达，NAT 为全锥型"],
    ["信令服务器", "pass", "wss 握手 101，往返 38ms"],
    ["成员连通性", "warn", "房间内只有本机，无对端可测"],
    ["文件共享服务", "pass", "SMB 服务运行中，445 端口监听"],
    ["主机名解析", "pass", "房间内主机名可解析到 TUN 地址"],
    ["共享防火墙规则", "pass", "入站规则已放行房间网段"],
  ];
  const FAST = [0, 1, 2];
  const view = $("#demo-view");
  const linkEl = $("#demo-link"), linkText = $("#demo-link-text");
  const roomChip = $("#demo-room"), codeEl = $("#demo-code"), badge = $("#demo-badge");
  let S = null;
  let tick = null;

  function fresh() {
    return {
      page: "connect", room: null, role: "房主", peer: false, uptime: 0,
      diag: null, diagBusy: false, chat: [], transfers: [], mounted: [],
      shares: [{ name: "课程资料", mode: "只读", size: "1.2 GB" }],
      presets: [
        { name: "Minecraft 私服", proto: "TCP", ports: "25565", on: true },
        { name: "泰拉瑞亚", proto: "UDP+TCP", ports: "7777", on: false },
      ],
      prefs: { autostart: false, tray: true, remember: true },
      down: 0, up: 0,
    };
  }
  const code = () => {
    const al = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const pick = (n) => Array.from({ length: n }, () => al[Math.floor(Math.random() * al.length)]).join("");
    return pick(4) + "-" + pick(4);
  };
  const fmtRate = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + " MB/s"
    : n > 1024 ? (n / 1024).toFixed(1) + " KB/s" : n + " B/s";

  function chrome() {
    const connected = !!S.room;
    linkEl.className = "link-state" + (connected ? (S.peer ? " on" : " wait") : "");
    linkText.textContent = connected ? (S.peer ? "P2P 直连" : "等待成员") : "未连接";
    roomChip.hidden = !connected;
    codeEl.textContent = S.room ? S.room.code : "—";
    badge.hidden = !connected;
    badge.textContent = connected ? (S.peer ? "2" : "1") : "";
    $("#demo-down").textContent = "↓ " + fmtRate(S.down);
    $("#demo-up").textContent = "↑ " + fmtRate(S.up);
    $$("#demo-nav button").forEach((b) => b.setAttribute("aria-current", String(b.dataset.view === S.page)));
  }

  function startTick() {
    stopTick();
    tick = setInterval(() => {
      if (!S.room) return;
      S.uptime++;
      if (S.peer) {
        S.down = 180000 + Math.floor(Math.random() * 900000);
        S.up = 40000 + Math.floor(Math.random() * 220000);
        S.transfers.forEach((t) => { t.pct = Math.min(100, t.pct + 3 + Math.random() * 6); });
      }
      chrome();
      if (S.page === "files" || S.page === "members") paint();
    }, 1000);
  }
  function stopTick() { if (tick) clearInterval(tick); tick = null; }

  function joinPeer() {
    setTimeout(() => {
      if (!S.room) return;
      S.peer = true;
      S.chat.push({ who: "室友的电脑", me: false, text: "进来了，延迟 23ms，开黑？" });
      S.transfers.push({ name: "游戏截图.zip", dir: "对方 → 本机", pct: 8 });
      toast("成员加入：室友的电脑（P2P 直连）");
      chrome(); paint();
    }, 2600);
  }

  /* ---- 各视图 ---- */
  function vConnect() {
    const c = !!S.room;
    return `
    <div class="panel">
      <div class="panel-head"><h3>当前链路</h3>
        ${c ? `<span class="pill ${S.peer ? "pill-ok" : "pill-warn"}"><span class="dot"></span>${S.peer ? "P2P 直连" : "等待成员"}</span>` : ""}
        <div class="spacer"></div>
        ${c ? `<button class="btn btn-sm" data-d="leave">断开连接</button>
               <button class="btn btn-sm" data-d="copy">复制邀请码</button>`
            : `<button class="btn btn-primary btn-sm" data-d="open-create">创建房间</button>
               <button class="btn btn-sm" data-d="open-join">加入房间</button>`}
      </div>
      ${c ? `<div class="kv">
          <div><b>10.20.30.1</b><span>TUN 虚拟网卡地址</span></div>
          <div><b>${esc(S.room.code)}</b><span>房间 / 邀请码</span></div>
          <div><b>${S.peer ? 2 : 1} 人</b><span>成员（直连 ${S.peer ? 1 : 0} · 中继 0）</span></div>
          <div><b>${S.uptime}s</b><span>连接时长</span></div>
        </div>`
      : `<div class="empty"><b>还没有连接任何房间</b>创建一个房间把邀请码发给朋友，或填朋友的邀请码加入。</div>`}
      ${S.form === "create" ? `
        <div class="inline-form" style="margin-top:12px">
          <label class="field"><span>房间名称</span><input data-d="name" value="周五联机" maxlength="32"></label>
          <label class="field"><span>虚拟网段</span><input data-d="subnet" value="10.20.30.0/24"></label>
          <button class="btn btn-primary btn-sm" data-d="create">创建</button>
          <button class="btn btn-sm" data-d="cancel">取消</button>
        </div>` : ""}
      ${S.form === "join" ? `
        <div class="inline-form" style="margin-top:12px">
          <label class="field"><span>房间号 / 邀请码</span><input data-d="jcode" placeholder="例如 7K42-QT9M"></label>
          <label class="field"><span>PSK</span><input data-d="jpsk" placeholder="房主给你的密钥"></label>
          <button class="btn btn-primary btn-sm" data-d="join">加入</button>
          <button class="btn btn-sm" data-d="cancel">取消</button>
        </div>` : ""}
    </div>
    <div class="panel">
      <div class="panel-head"><h3>本机信息</h3><span class="pill">演示数据</span></div>
      <div class="kv">
        <div><b>DEMO-PC-A</b><span>主机名</span></div>
        <div><b>Windows 11</b><span>系统</span></div>
        <div><b>192.168.1.20</b><span>内网 IP</span></div>
        <div><b>203.0.113.10</b><span>公网地址（文档示例段）</span></div>
        <div><b>全锥型</b><span>NAT 类型</span></div>
        <div><b>1420</b><span>MTU</span></div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>一键诊断</h3>
        ${S.diagBusy ? `<span class="pill pill-warn">检测中</span><div class="spacer"></div><span class="spinner"></span>`
          : S.diag ? `<span class="pill pill-ok"><span class="dot"></span>${S.diag.pass} 通过 · ${S.diag.warn} 提醒</span>
                     <div class="spacer"></div><button class="btn btn-sm" data-d="diag">重新诊断</button>`
          : `<span class="sub">检查 UDP 出站、NAT、MTU、wintun 与服务器连通性</span>
             <div class="spacer"></div><button class="btn btn-sm" data-d="diag">开始诊断</button>`}
      </div>
      ${S.diag ? `<div class="diag">${S.diag.rows.map((r) => r ? diagRow(r) : diagRow(null)).join("")}</div>` : ""}
    </div>`;
  }
  function diagRow(r) {
    if (!r) return `<div class="diag-item pending"><span class="mark"></span>
      <span class="txt"><b>检测中…</b></span><span class="detail">等待结果</span></div>`;
    const mark = { pass: "✓", warn: "!", fail: "✕" }[r[1]] || "·";
    return `<div class="diag-item ${r[1]}"><span class="mark">${mark}</span>
      <span class="txt"><b>${esc(r[0])}</b><span class="detail">${esc(r[2])}</span></span>
      <span class="pill ${r[1] === "pass" ? "pill-ok" : r[1] === "warn" ? "pill-warn" : "pill-danger"}">${
        { pass: "通过", warn: "提醒", fail: "失败" }[r[1]]}</span></div>`;
  }
  function runDiag() {
    S.diagBusy = true;
    S.diag = { rows: DIAG_ROWS.map(() => null), pass: 0, warn: 0 };
    paint();
    // 与核心一致：先 9 行骨架，再两波并发回填（快的权限/网卡先回）
    setTimeout(() => {
      FAST.forEach((i) => { S.diag.rows[i] = DIAG_ROWS[i]; });
      paint();
      setTimeout(() => {
        DIAG_ROWS.forEach((r, i) => { if (!FAST.includes(i)) S.diag.rows[i] = r; });
        S.diag.pass = DIAG_ROWS.filter((r) => r[1] === "pass").length;
        S.diag.warn = DIAG_ROWS.filter((r) => r[1] === "warn").length;
        S.diagBusy = false;
        paint();
        toast(`诊断完成：${S.diag.pass} 项通过，${S.diag.warn} 项提醒`);
      }, 1500);
    }, 900);
  }

  function vMembers() {
    if (!S.room) return `<div class="panel"><div class="empty"><b>先连接一个房间</b>成员列表只在房间内可见。</div></div>`;
    const rows = [`<tr><td>本机（我）</td><td><span class="pill pill-warn">${S.role}</span></td>
      <td><code>10.20.30.1</code></td><td>—</td><td>—</td><td>刚刚</td></tr>`];
    if (S.peer) rows.push(`<tr><td>室友的电脑</td><td><span class="pill">成员</span></td>
      <td><code>10.20.30.2</code></td><td><span class="pill pill-ok"><span class="dot"></span>直连</span></td>
      <td>23ms</td><td>${S.uptime}s 前</td></tr>`);
    return `
    <div class="kv">
      <div><b>${S.peer ? 2 : 1}</b><span>在线成员</span></div>
      <div><b>${S.peer ? "23ms" : "—"}</b><span>平均延迟</span></div>
      <div><b>${fmtRate(S.down * S.uptime)}</b><span>下行总量</span></div>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>成员列表</h3><div class="spacer"></div>
        <button class="btn btn-sm" data-d="copy">邀请成员</button></div>
      <table class="tbl"><thead><tr><th>昵称</th><th>角色</th><th>TUN 地址</th><th>连接</th><th>延迟</th><th>活跃</th></tr></thead>
        <tbody>${rows.join("")}</tbody></table>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>房间聊天</h3><span class="sub">演示回显，不会真的发出去</span></div>
      <div class="chat-log" id="demo-chat">${S.chat.length
        ? S.chat.map((m) => `<div class="msg${m.me ? " me" : ""}"><b>${esc(m.who)}</b>${esc(m.text)}</div>`).join("")
        : `<div class="msg muted">还没有消息</div>`}</div>
      <form class="chat-form" data-d="chat-form">
        <input data-d="chat-input" placeholder="发送给房间成员…" maxlength="200" autocomplete="off">
        <button class="btn btn-primary btn-sm" type="submit">发送</button>
      </form>
    </div>`;
  }

  function vFiles() {
    if (!S.room) return `<div class="panel"><div class="empty"><b>先连接一个房间</b>文件共享只在房间内的加密隧道里可达，不会暴露到公网。</div></div>`;
    return `
    <div class="panel">
      <div class="panel-head"><h3>我的共享</h3><div class="spacer"></div>
        <button class="btn btn-sm" data-d="add-share">添加共享</button></div>
      <table class="tbl"><thead><tr><th>名称</th><th>权限</th><th>大小</th><th></th></tr></thead><tbody>
        ${S.shares.map((s, i) => `<tr><td>${esc(s.name)}</td>
          <td><span class="pill ${s.mode === "只读" ? "" : "pill-warn"}">${esc(s.mode)}</span></td>
          <td>${esc(s.size)}</td><td><button class="btn btn-sm" data-d="toggle-rw" data-i="${i}">切换只读/可写</button></td></tr>`).join("")}
      </tbody></table>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>对方的共享</h3></div>
      ${S.peer ? `<table class="tbl"><thead><tr><th>名称</th><th>来自</th><th>权限</th><th></th></tr></thead><tbody>
        <tr><td>游戏截图</td><td>室友的电脑</td><td><span class="pill">只读</span></td>
        <td>${S.mounted.includes("游戏截图")
          ? `<span class="pill pill-ok"><span class="dot"></span>已映射为 Z:</span>`
          : `<button class="btn btn-sm" data-d="mount">映射为盘符</button>`}</td></tr>
        </tbody></table>`
      : `<div class="empty"><b>还没有成员加入</b>成员加入后，这里会列出对方愿意共享的目录。</div>`}
    </div>
    <div class="panel">
      <div class="panel-head"><h3>传输</h3></div>
      ${S.transfers.length ? S.transfers.map((t) => `
        <div style="margin-bottom:10px">
          <div style="display:flex;gap:10px;font-size:12.5px"><span>${esc(t.name)}</span>
            <span class="muted">${esc(t.dir)}</span><div class="spacer"></div>
            <span class="mono">${Math.floor(t.pct)}%</span></div>
          <div class="bar"><i style="width:${Math.floor(t.pct)}%"></i></div>
        </div>`).join("")
      : `<div class="empty"><b>暂无传输</b>映射盘符或拖文件进来就会出现在这里。</div>`}
    </div>`;
  }

  function vGames() {
    return `
    <div class="panel">
      <div class="panel-head"><h3>游戏预设</h3>
        <span class="sub">告诉核心哪些端口要走隧道；其他成员用主机的 TUN 地址连接</span>
        <div class="spacer"></div><button class="btn btn-sm" data-d="new-preset">新建预设</button></div>
      <div class="grid c2">
        ${S.presets.map((p, i) => `
          <div class="panel" style="background:var(--bg-2)">
            <div class="panel-head"><h3>${esc(p.name)}</h3><div class="spacer"></div>
              <button class="btn btn-sm ${p.on ? "btn-primary" : ""}" data-d="toggle-preset" data-i="${i}">${p.on ? "已启用" : "启用"}</button></div>
            <p class="sub mono">${esc(p.proto)} · ${esc(p.ports)}</p>
          </div>`).join("")}
      </div>
      ${S.form === "preset" ? `
        <div class="inline-form" style="margin-top:12px">
          <label class="field"><span>名称</span><input data-d="pname" placeholder="例如：Dota1 IMBA" maxlength="24"></label>
          <label class="field"><span>协议</span><input data-d="pproto" value="UDP+TCP"></label>
          <label class="field"><span>端口 / 范围</span><input data-d="pports" placeholder="6112, 9000-9100"></label>
          <button class="btn btn-primary btn-sm" data-d="save-preset">保存</button>
          <button class="btn btn-sm" data-d="cancel">取消</button>
        </div>` : ""}
    </div>
    <div class="panel"><p class="sub">例：私服 Minecraft 填 TCP 25565，泰拉瑞亚填 TCP+UDP 7777。启用后房间成员访问 <code>10.20.30.1:25565</code> 就等于访问你本机的游戏服务。</p></div>`;
  }

  function vSettings() {
    const row = (key, label, desc) => `
      <div class="dl-row"><div><b>${label}</b><div class="sub">${desc}</div></div>
        <div class="spacer"></div>
        <button class="btn btn-sm ${S.prefs[key] ? "btn-primary" : ""}" data-d="pref" data-k="${key}">${S.prefs[key] ? "开" : "关"}</button></div>`;
    return `
    <div class="panel">
      <div class="panel-head"><h3>常规</h3></div>
      ${row("autostart", "开机自启", "登录 Windows 后自动收起到托盘")}
      ${row("tray", "关闭时收起到托盘", "点窗口关闭只隐藏，托盘退出才真正结束")}
      ${row("remember", "记住账号", "下次打开自动填用户名")}
    </div>
    <div class="panel">
      <div class="panel-head"><h3>连接</h3></div>
      <div class="kv">
        <div><b>signal.example.com</b><span>信令服务器（wss，示例地址）</span></div>
        <div><b>10.20.30.0/24</b><span>默认虚拟网段</span></div>
        <div><b>0.1.0</b><span>核心版本</span></div>
      </div>
      <p class="sub" style="margin-top:10px">真实成品里这些项可改；演示只保留开关点击，改网络参数需要重启核心。</p>
    </div>`;
  }

  function paint() {
    chrome();
    const fn = { connect: vConnect, members: vMembers, files: vFiles, games: vGames, settings: vSettings }[S.page];
    view.innerHTML = fn();
    const log = $("#demo-chat");
    if (log) log.scrollTop = log.scrollHeight;
  }

  view.addEventListener("submit", (e) => {
    const f = e.target.closest("[data-d=chat-form]");
    if (!f) return;
    e.preventDefault();
    const input = $("[data-d=chat-input]", f);
    const text = input.value.trim();
    if (!text) return;
    S.chat.push({ who: "本机（我）", me: true, text });
    input.value = "";
    paint();
    setTimeout(() => {
      if (!S.peer) return;
      S.chat.push({ who: "室友的电脑", me: false, text: "收到，这就开。" });
      if (S.page === "members") paint();
    }, 1200);
  });

  view.addEventListener("click", (e) => {
    const b = e.target.closest("[data-d]");
    if (!b) return;
    const act = b.dataset.d;
    const val = (sel) => { const el = $(sel, view); return el ? el.value.trim() : ""; };
    if (act === "open-create") { S.form = "create"; paint(); }
    else if (act === "open-join") { S.form = "join"; paint(); }
    else if (act === "cancel") { S.form = null; paint(); }
    else if (act === "create") {
      const name = val("[data-d=name]") || "TunP2P 房间";
      S.room = { code: code(), name }; S.role = "房主"; S.form = null; S.uptime = 0;
      toast("房间已创建：" + S.room.code); paint(); startTick(); joinPeer();
    } else if (act === "join") {
      const c = val("[data-d=jcode]");
      if (!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/i.test(c)) { toast("邀请码格式应为 XXXX-YYYY", "err"); return; }
      if (!val("[data-d=jpsk]")) { toast("PSK 不能为空", "err"); return; }
      S.room = { code: c.toUpperCase(), name: "朋友的房间" }; S.role = "成员"; S.form = null; S.uptime = 0;
      S.peer = true; toast("已加入房间：" + S.room.code); paint(); startTick();
    } else if (act === "leave") {
      S.room = null; S.peer = false; S.transfers = []; S.mounted = []; S.chat = [];
      stopTick(); S.down = S.up = 0; toast("已断开连接"); paint();
    } else if (act === "copy") {
      toast("邀请码已复制：" + (S.room ? S.room.code : "—") + "（演示）");
    } else if (act === "diag") { runDiag(); }
    else if (act === "add-share") {
      S.shares.push({ name: "新建共享 " + (S.shares.length + 1), mode: "只读", size: "0 B" });
      toast("已添加共享（演示）"); paint();
    } else if (act === "toggle-rw") {
      const s = S.shares[+b.dataset.i]; s.mode = s.mode === "只读" ? "可写" : "只读"; paint();
    } else if (act === "mount") {
      S.mounted.push("游戏截图"); toast("已映射为 Z: 盘（演示）"); paint();
    } else if (act === "new-preset") { S.form = "preset"; paint(); }
    else if (act === "save-preset") {
      const name = val("[data-d=pname]"), ports = val("[data-d=pports]");
      if (!name || !ports) { toast("名称和端口都要填", "err"); return; }
      S.presets.push({ name, proto: val("[data-d=pproto]") || "UDP", ports, on: true });
      S.form = null; toast("预设已保存：" + name); paint();
    } else if (act === "toggle-preset") {
      const p = S.presets[+b.dataset.i]; p.on = !p.on; paint();
    } else if (act === "pref") {
      const k = b.dataset.k; S.prefs[k] = !S.prefs[k]; paint();
    }
  });

  $("#demo-nav").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-view]");
    if (!b) return;
    S.page = b.dataset.view; S.form = null; paint();
  });
  $("#demo-copy").addEventListener("click", () => toast("邀请码已复制：" + (S.room ? S.room.code : "—") + "（演示）"));
  $("#demo-reset").addEventListener("click", () => {
    stopTick(); S = fresh(); paint(); toast("演示已重置");
  });

  S = fresh();
  paint();
})();