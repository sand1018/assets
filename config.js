// 生成 mihomo 配置：保留 SubStore 订阅节点，只覆写 DNS、TUN、策略组和规则。
// 支持双模：默认桌面端；SubStore 脚本链接附 #mode=openclash 时输出 OpenClash 软路由适配版。
function main(config, profileName) {
  config = config || {};

  const rawProxies = Array.isArray(config.proxies) ? config.proxies : [];
  // 去掉官网/流量/到期等说明项，避免污染 url-test 与策略组。
  const proxies = rawProxies.filter(
    (proxy) => proxy && proxy.name && !isNonNodeName(proxy.name),
  );
  config.proxies = proxies;
  const nodeNames = collectNodeNames(proxies);
  const hasNodes = nodeNames.length > 0;
  const usableNodes = hasNodes ? nodeNames : [];

  // 测速地址，所有 url-test 组共用。
  const URL_TEST = "http://www.gstatic.com/generate_204";

  // 国内 DoH：国内域名和直连流量使用，强制走 DIRECT。
  // 只用带 IP SAN 的纯 IP DoH（已核实 223.5.5.5 / 223.6.6.6 证书 SAN 含对应 IP）。
  // 不用 doh.pub：域名 DoH 必须经 bootstrap 明文解析，且 DNSPod 对 DNSSEC 校验不完整。
  const CN_DOH = [
    "https://223.5.5.5/dns-query#DIRECT",
    "https://223.6.6.6/dns-query#DIRECT",
  ];

  // 策略组名：纯文字；图标由 proxy-groups 的 icon 字段提供（面板需支持，如 metacubexd/Verge）。
  const G = {
    select: "节点选择",
    auto: "自动选择",
    stream: "流媒体",
    ai: "AI",
    telegram: "Telegram",
    google: "Google",
    apple: "Apple",
    microsoft: "Microsoft",
    // 仅国外个人网盘；国内盘走下方 cn 直连，不进本组。
    cloud: "网盘",
    bilibili: "哔哩哔哩",
    game: "游戏",
    final: "漏网之鱼",
  };

  // 游戏平台域名集（MetaCubeX geosite）；挂到 G.game。
  const GAME_SITES = [
    "steam",
    "epicgames",
    "ea",
    "origin",
    "nintendo",
    "playstation",
  ];

  // blackmatrix7 Clash classical 规则：国外网盘域名/进程，挂到 G.cloud。
  // Google Drive 归 Google 组，不进本组。
  // 不含 Baidu/115 等国内盘；不含 Yandex 全站（过宽会把搜索等一并卷进网盘组）。
  const BM_CLASH =
    "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash";
  const CLOUD_RULES = [
    "PikPak",
    "MEGA",
    "Dropbox",
    "OneDrive",
    "TeraBox",
    "Dubox",
  ];

  // 国外 DoH：默认解析器使用，跟随「节点选择」总闸。只用 Cloudflare（隐私更好：不发 ECS，权威查询带 DO）。
  // 选节点/自动/地区时经代理出站（无 DNS 真 IP 直出）；选 DIRECT 时与关代理一致，DNS 也直连。
  // 全部用纯 IP 形式，从源头避开下方对 dns.google / cloudflare-dns.com 的 REJECT 规则。
  // 这两台 IP 不得写入 DOH_BLOCK_IPS：总闸为 DIRECT 时 DoH 走直连，IP REJECT 会掐死国外解析，
  // 查询随后落到国内解析器（泄露 + DNSSEC 校验被跳过）。浏览器 Secure DNS 仍被域名规则拦截。
  const FOREIGN_DOH = [
    `https://1.1.1.1/dns-query#${G.select}`,
    `https://1.0.0.1/dns-query#${G.select}`,
  ];

  // bootstrap 只解析 DoH 服务器域名；必须是 IP，且用加密 DNS，避免 UDP/53 明文泄露。
  // 当前 CN_DOH / FOREIGN_DOH 均为纯 IP，正常路径不会用到；留作以后若再加域名 DoH 的兜底。
  const BOOTSTRAP_DNS = [
    "https://223.5.5.5/dns-query",
    "https://223.6.6.6/dns-query",
    "tls://223.5.5.5",
  ];

  // 第三方公共 DNS / DoH / DoT 拦截（尽量彻底）：防浏览器/系统 Secure DNS 绕过 fake-ip 分流。
  // 不含 223.5.5.5 / 223.6.6.6 —— CN_DOH / bootstrap 自用。
  // 不含 1.1.1.1 / 1.0.0.1 —— FOREIGN_DOH 自用；域名形态仍拦。
  // 纯 DNS anycast 用 IP 全端口 REJECT；普通网站 HTTP/3 不走这些 IP，可正常分流。
  // 无法穷尽所有自建/商业 DoH；系统侧仍建议关闭 Secure DNS。
  const DOH_BLOCK_SUFFIXES = [
    // Google
    "dns.google",
    "dns.google.com",
    // Cloudflare（含 mozilla/chrome/family/security 等子域）
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.cloudflare.com",
    // Quad9
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "dns12.quad9.net",
    "dns13.quad9.net",
    // OpenDNS / Cisco
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "doh.sandbox.opendns.com",
    "cisco-udns.com",
    // AdGuard
    "adguard-dns.com",
    "adguard-dns.ru",
    "dns.adguard.com",
    "dns-family.adguard.com",
    "dns-unfiltered.adguard.com",
    // NextDNS / Control D
    "dns.nextdns.io",
    "dns.controld.com",
    // Apple Private Relay / 系统 DoH
    "doh.dns.apple.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask.apple-dns.net",
    // 其它常见公共 DoH
    "doh.cleanbrowsing.org",
    "security.cleanbrowsing.org",
    "family.cleanbrowsing.org",
    "adult.cleanbrowsing.org",
    "dns.sb",
    "doh.sb",
    "doh.dns.sb",
    "dns.switch.ch",
    "dns.mullvad.net",
    "adblock.dns.mullvad.net",
    "base.dns.mullvad.net",
    "extended.dns.mullvad.net",
    "family.dns.mullvad.net",
    "all.dns.mullvad.net",
    "wikimedia-dns.org",
    "dns.oszx.co",
    "doh.appliedprivacy.net",
    "doh.libredns.gr",
    "dnsforge.de",
    "ordns.he.net",
    "dns.twnic.tw",
    "doh.360.cn",
    "dns.alidns.com",
    "dns.rubyfish.cn",
    "i.233py.com",
    "dns.aa.net.uk",
    "doh.ffmuc.net",
    "dns.digitale-gesellschaft.ch",
    "odvr.nic.cz",
    "doh.pi-dns.com",
    "dns.pi-dns.com",
    // DNSPod / doh.pub：已移出 CN_DOH，拦掉以免应用走 Tencent DoH 绕过 fake-ip。
    "doh.pub",
    "dns.pub",
    "dot.pub",
  ];

  // 公共递归 DNS 的 anycast IP（专用解析器，非整站 CDN）。全端口 REJECT 以覆盖 DoH2/DoH3/DoT/非常规端口。
  const DOH_BLOCK_IPS = [
    // Cloudflare DNS 家庭/安全变体。1.1.1.1 / 1.0.0.1 留给 FOREIGN_DOH，不在此拦截。
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    // Google Public DNS：已移出 FOREIGN_DOH，主备一并拦。
    "8.8.8.8",
    "8.8.4.4",
    // DNSPod（119.29.29.29 明文 DNSSEC 校验不完整；DoH IP 会绕过 fake-ip）
    "119.29.29.29",
    "1.12.12.12",
    "120.53.53.53",
    // Quad9
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.10",
    "149.112.112.10",
    "9.9.9.11",
    "149.112.112.11",
    "9.9.9.12",
    "149.112.112.12",
    "9.9.9.13",
    "149.112.112.13",
    // OpenDNS
    "208.67.222.222",
    "208.67.220.220",
    "208.67.222.123",
    "208.67.220.123",
    "208.67.222.2",
    "208.67.220.2",
    // AdGuard DNS
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "94.140.14.140",
    "94.140.14.141",
    // CleanBrowsing
    "185.228.168.9",
    "185.228.169.9",
    "185.228.168.10",
    "185.228.169.11",
    "185.228.168.168",
    "185.228.169.168",
    // Control D
    "76.76.2.0",
    "76.76.10.0",
    "76.76.2.1",
    "76.76.10.1",
    "76.76.2.2",
    "76.76.10.2",
    "76.76.2.3",
    "76.76.10.3",
    "76.76.2.4",
    "76.76.10.4",
    "76.76.2.5",
    "76.76.10.5",
    // Comodo Secure DNS
    "8.26.56.26",
    "8.20.247.20",
    // Yandex DNS
    "77.88.8.8",
    "77.88.8.1",
    "77.88.8.2",
    "77.88.8.3",
    "77.88.8.88",
    "77.88.8.7",
    // DNS.SB
    "185.222.222.222",
    "185.184.222.222",
    // LibreDNS
    "116.202.176.26",
    "116.203.70.27",
    // Mullvad DNS
    "194.242.2.2",
    "194.242.2.3",
    "194.242.2.4",
    "194.242.2.5",
    "194.242.2.6",
    "194.242.2.9",
    // NextDNS 公共 anycast（账号专用 IP 无法穷尽，靠域名规则）
    "45.90.28.0",
    "45.90.30.0",
    "45.90.28.167",
    "45.90.30.167",
    // Level3 / CenturyLink
    "209.244.0.3",
    "209.244.0.4",
    // Verisign Public DNS
    "64.6.64.6",
    "64.6.65.6",
    // Neustar / UltraDNS
    "156.154.70.1",
    "156.154.71.1",
    "156.154.70.2",
    "156.154.71.2",
    "156.154.70.3",
    "156.154.71.3",
    "156.154.70.4",
    "156.154.71.4",
    "156.154.70.5",
    "156.154.71.5",
    // Quad101 (TWNIC)
    "101.101.101.101",
    "101.102.103.104",
    // OpenNIC 常用
    "192.71.245.208",
    "94.247.43.254",
    // Switch.ch
    "130.59.31.248",
    "130.59.31.251",
  ];

  // 手动直连特例：集中管理，避免散落在 rules 中段难维护。
  const MANUAL_DIRECT = [
    "DOMAIN-SUFFIX,lggafw.com,DIRECT",
    "DOMAIN-SUFFIX,tyhmobile.com,DIRECT",
    "DOMAIN-SUFFIX,plexins.com,DIRECT",
    "DOMAIN-SUFFIX,lanhuapp.com,DIRECT",
  ];

  // 指纹浏览器强制走节点选择。网页流量在内核进程，不在 Electron 壳里：
  //   Windows：RoxyChrome.exe / RoxyFirefox.exe / roxynet.exe / RoxyBrowser.exe
  //            （已在本机核对，chrome-bin 与 default-browser-bin）
  //   macOS：进程名无 .exe；真正发包的是 "RoxyChrome Helper"、"RoxyBrowser Helper"，
  //          以及 Helper (Renderer) / (GPU) 这类带角色后缀的可执行名。
  // 须位于 private 直连之后（127.0.0.1 的本机调试/IPC 仍直连），
  // 并位于 STUN、.cn、国区 Apple/Microsoft 等任何 DIRECT 之前，避免真实 IP 漏出。
  // 整进程进节点选择，不按域名再拆组，保证同一窗口出口一致。
  // 软路由上看不到对端进程，这条空跑。
  const ROXY_PROXY = [
    `PROCESS-NAME-REGEX,(?i)^(RoxyBrowser|RoxyChrome|RoxyFirefox|roxynet)( Helper.*)?(\\.exe)?$,${G.select}`,
  ];

  // 远程桌面 / 远控软件优先直连：必须放在 STUN 代理规则前面。
  const REMOTE_DESKTOP_DIRECT = [
    "PROCESS-NAME-REGEX,(?i)(uuremote|gameviewer|uuyc|todesk|sunlogin|anydesk|teamviewer|rustdesk|mstsc),DIRECT",
    "DOMAIN-SUFFIX,todesk.com,DIRECT",
    "DOMAIN-SUFFIX,todesk.cn,DIRECT",
    "DOMAIN-SUFFIX,oray.com,DIRECT",
    "DOMAIN-SUFFIX,sunlogin.oray.com,DIRECT",
    "DOMAIN-SUFFIX,anydesk.com,DIRECT",
    "DOMAIN-SUFFIX,teamviewer.com,DIRECT",
    "DOMAIN-SUFFIX,rustdesk.com,DIRECT",
  ];

  // 可信 P2P 应用白名单：明确信任、需要真实 IP 打洞的应用，特批直连。
  // ⚠️ 隐私权衡：这会让对应应用的 STUN/打洞流量暴露真实公网 IP，与全局「STUN 强制走代理」的
  //    防泄露设计是有意冲突的特例——仅对这里列出的应用生效，不影响其它 STUN 流量。
  const TRUSTED_P2P = {
    // 进程名：进程规则能兜住发往动态 peer 裸 IP 的 P2P 数据，是覆盖动态 IP 的主要办法。
    //   parsecd.exe — Windows 负责联网的主进程（已核实，C:\Program Files\Parsec\parsecd.exe）。
    //   Parsec      — macOS 上 Parsec.app 的进程名（首字母大写）。⚠️ 切勿用小写 "parsecd"：
    //                 那是 Apple Siri/位置框架的系统守护进程（/usr/libexec/parsecd），与 Parsec 无关，
    //                 误用会放行 Siri 流量且抓不到真正的 Parsec。Mac 上若仍匹配不到，
    //                 请用活动监视器或 mihomo 连接面板确认实际进程名后替换。
    //                 注：跨平台名互不干扰——Windows 上 "Parsec" 匹配不到，macOS 上 "parsecd.exe" 匹配不到。
    processes: ["parsecd.exe", "Parsec"],
    // 域名兜底（平台无关）：进程规则在 UDP 上可能失效时，至少保住信令/STUN 域名（stun.parsec.app、kessel-*）。
    domains: ["parsec.app"],
    // 端口兜底默认关闭：全局 UDP 端口直连不限进程，会扩大真实 IP 暴露面。
    // 若进程规则在 UDP 上失效且已在 Parsec 两端固定端口（Host Start Port=8000、Client Port=9000），
    // 可显式改为 ["8000-8009", "9000-9009"] 作为安全网。
    udpPorts: [],
  };

  // 按节点名关键字归类地区；匹配不到节点的地区组自动剔除，避免空组报错。
  // name 为纯地区名（展示名）；正则里的国旗 emoji 仅用于识别节点名，不写进策略组名。
  const regionDefs = [
    {
      name: "香港",
      re: /香港|Hong\s?Kong|🇭🇰|(^|[^a-z])hk([^a-z]|$)/i,
    },
    {
      name: "台湾",
      re: /台湾|台灣|Taiwan|🇹🇼|(^|[^a-z])tw([^a-z]|$)/i,
    },
    {
      name: "日本",
      re: /日本|东京|大阪|Japan|🇯🇵|(^|[^a-z])jp([^a-z]|$)/i,
    },
    {
      name: "新加坡",
      re: /新加坡|狮城|獅城|Singapore|🇸🇬|(^|[^a-z])sg([^a-z]|$)/i,
    },
    {
      // 不用裸 America：会误收 South America / American Samoa 等。
      name: "美国",
      re: /美国|美國|United\s?States|🇺🇸|(^|[^a-z])(us|usa)([^a-z]|$)/i,
    },
    {
      name: "韩国",
      re: /韩国|韓國|首尔|Korea|🇰🇷|(^|[^a-z])kr([^a-z]|$)/i,
    },
    {
      // 只用 uk 代码：gb 会误伤「剩余100GB」等流量标签，故不启用。
      // 不用裸 London：会把 Frankfurt-London / DE-London 等多地拼接名误收进英国。
      // 保留中文「伦敦」（机场节点几乎总是英区）；英文请靠 UK / Britain / 英国。
      name: "英国",
      re: /英国|英國|United\s?Kingdom|Britain|伦敦|🇬🇧|(^|[^a-z])uk([^a-z]|$)/i,
    },
    {
      name: "德国",
      re: /德国|德國|Germany|🇩🇪|(^|[^a-z])de([^a-z]|$)/i,
    },
    {
      name: "法国",
      re: /法国|法國|France|🇫🇷|(^|[^a-z])fr([^a-z]|$)/i,
    },
    {
      name: "荷兰",
      re: /荷兰|荷蘭|Netherlands|Holland|🇳🇱|(^|[^a-z])nl([^a-z]|$)/i,
    },
    {
      // 不用裸 ca：会误收 US-CA（加州）。改用 can / 全称 / 城市 / Emoji；配合下方首命中分配。
      name: "加拿大",
      re: /加拿大|Canada|🇨🇦|Toronto|Vancouver|Montreal|Ottawa|Calgary|Edmonton|多伦多|温哥华|蒙特利尔|渥太华|卡加利|埃德蒙顿|(^|[^a-z])can([^a-z]|$)/i,
    },
    {
      // 用「澳洲/澳大利亚」而非裸「澳」，避开澳门。
      name: "澳大利亚",
      re: /澳大利亚|澳洲|Australia|🇦🇺|(^|[^a-z])au([^a-z]|$)/i,
    },
    {
      name: "泰国",
      re: /泰国|泰國|Thailand|🇹🇭|(^|[^a-z])th([^a-z]|$)/i,
    },
    // 省略 my 代码：撞英文 "my"，仅靠名称/Emoji 匹配。
    { name: "马来西亚", re: /马来西亚|马来|Malaysia|🇲🇾/i },
    {
      name: "越南",
      re: /越南|Vietnam|🇻🇳|(^|[^a-z])vn([^a-z]|$)/i,
    },
    {
      name: "菲律宾",
      re: /菲律宾|菲律賓|Philippines|🇵🇭|(^|[^a-z])ph([^a-z]|$)/i,
    },
    {
      name: "俄罗斯",
      re: /俄罗斯|俄羅斯|俄国|Russia|🇷🇺|(^|[^a-z])ru([^a-z]|$)/i,
    },
    {
      name: "土耳其",
      re: /土耳其|Turkey|🇹🇷|(^|[^a-z])tr([^a-z]|$)/i,
    },
    // 省略 in 代码：撞英文 "in"，仅靠名称/Emoji 匹配。
    { name: "印度", re: /印度|India|🇮🇳/i },
  ];
  const regionGroups = buildRegionGroups(regionDefs, nodeNames);
  const regionNames = collectRegionNames(regionGroups);

  // MetaCubeX/meta-rules-dat 的 meta 分支：mihomo 官方维护，每日更新。
  const RS_PREFIX =
    "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
  // 有节点时显式通过自动选择拉取规则集，避免依赖冷启动兜底或总闸切 DIRECT 后更新失败。
  const providerProxy = hasNodes ? G.auto : undefined;
  const siteProvider = (name) =>
    buildSiteProvider(RS_PREFIX, name, providerProxy);
  const ipProvider = (name) => buildIpProvider(RS_PREFIX, name, providerProxy);
  const bmProvider = (folder) =>
    buildBmClassicalProvider(BM_CLASH, folder, providerProxy);

  Object.assign(config, {
    // 开启顶层 ipv6 仅用于让 TUN 接管系统 IPv6 路由（无 IPv6 协议栈时内核自动忽略）；
    // 配合下方 dns.ipv6: false + IP-CIDR6,::/0,REJECT，从内核层封死公网 IPv6 旁路泄露。
    ipv6: true,
    mode: "rule",
    "log-level": "info",
    "tcp-concurrent": true,

    // 统一延迟：剔除握手开销，url-test 测出的延迟更接近真实体感，Auto 组选节点更准。
    "unified-delay": true,

    // 进程匹配模式：strict 由内核按需查找，省掉 always 对每条连接的强制进程查找。
    // ⚠️ 若远控/Parsec 的进程直连规则失效（尤其 UDP 打洞流量），改回 "always"。
    "find-process-mode": "strict",

    profile: {
      "store-selected": true,
      // 缓存 fake-ip 映射以加速启动；注意：改动下方 fake-ip-filter 后需手动清一次 fake-ip 缓存，
      // 否则新加入 filter 的域名仍可能命中旧映射、走错路径。
      "store-fake-ip": true,
    },

    // 域名嗅探：fake-ip 丢映射或应用直连 IP 时，从载荷还原域名再走规则。
    // - HTTP/TLS：TCP Host / SNI
    // - QUIC：UDP/443 等 ClientHello 里的 SNI（HTTP/3）；不配 ports 时内核默认也只嗅 443
    // - STUN/TURN 明文无 SNI，嗅探无能为力 → 仍靠 stun 规则集 + 3478-3481 / 5349-5350 / 19302-19309 直接 REJECT
    sniffer: {
      enable: true,
      "force-dns-mapping": true,
      "parse-pure-ip": true,
      // 全局 false：QUIC/UDP 不改目标 IP（部分 HTTP/3 CDN 会异常）。
      // HTTP/TLS 必须 override：Cursor Helper 等会绕过 fake-ip 直连真实 IP，
      // 不覆盖则按 IP 先命中 MATCH（漏网之鱼），面板虽显示 api2.cursor.sh 却进不了 AI 组。
      "override-destination": false,
      sniff: {
        HTTP: { ports: [80, "8080-8880"], "override-destination": true },
        TLS: { ports: [443, 8443], "override-destination": true },
        // 补上 QUIC：否则 HTTP/3 走裸 IP 时只能靠 IP 规则，geosite 全失效。
        QUIC: { ports: [443, 8443] },
      },
      "skip-domain": ["+.push.apple.com", "+.teams.microsoft.com"],
    },

    tun: {
      enable: true,
      // mixed：DNS 劫持比 system 更稳；若某应用异常再退回 system。
      stack: "mixed",
      // mihomo sing_tun 中 any:53 已同时劫持 UDP/53 与 TCP/53（含发往 IPv6 DNS 的 53 端口）；
      // 853 改由下方 DST-PORT,853,REJECT 拦截。
      "dns-hijack": ["any:53"],
      "auto-route": true,
      "auto-detect-interface": true,
    },

    dns: {
      enable: true,
      // 不返回 AAAA 记录、不分配 IPv6 fake-ip，所有域名流量统一走 IPv4。
      ipv6: false,
      "enhanced-mode": "fake-ip",
      "fake-ip-range": "198.18.0.1/16",
      "use-hosts": false,
      "respect-rules": true,

      // bootstrap 只解析 DoH 服务器域名，不承载普通域名查询；加密 IP，无 UDP/53 明文。
      "default-nameserver": BOOTSTRAP_DNS,

      // 解析代理节点域名，打破 respect-rules 的循环依赖。
      "proxy-server-nameserver": CN_DOH,

      // 直连流量解析：国内 DoH。
      "direct-nameserver": CN_DOH,
      "direct-nameserver-follow-policy": false,

      // 默认解析器：国外 DoH 经节点选择（与总闸一致；DIRECT 时 DNS 也直连），国内域名由 nameserver-policy 指回 CN_DOH。
      nameserver: FOREIGN_DOH,

      "nameserver-policy": {
        "rule-set:private": ["system"],
        "rule-set:cn": CN_DOH,
        "+.cn": CN_DOH,
        // +.push.apple.com 在 fake-ip-filter 中且 Apple 组默认 DIRECT，走 CN_DOH 拿国内就近 APNs IP；
        // 不放整包 applecn/microsoftcn，msftconnecttest/msftncsi 走 Microsoft 代理组，保持 FOREIGN_DOH 解析更一致。
        "+.push.apple.com": CN_DOH,
      },

      // 不再放通用 +.stun.*，避免浏览器 WebRTC/STUN 丢失 fake-ip 域名上下文。
      // NTP 故意不进 filter：UDP/123 无 SNI，必须保留 fake-ip 域名映射才能命中下方 ntp 规则集；
      // 放进 filter 会解析成真 IP，随后被 applecn/cn 直连，Claude 时区检测会看到国内。
      "fake-ip-filter": [
        "+.lan",
        "+.local",
        "+.localdomain",
        "+.home.arpa",
        "localhost.ptlogin2.qq.com",
        "*.msftconnecttest.com",
        "*.msftncsi.com",
        "+.ocsp.*",
        "+.crl.*",
        "*.stun.playstation.net",
        "*.srv.nintendo.net",
        "+.push.apple.com",
        "*.battle.net",
        "*.battlenet.com.cn",
      ],
    },

    "rule-providers": {
      private: siteProvider("private"),
      privateip: ipProvider("private"),
      stun: siteProvider("category-stun"),
      ai: siteProvider("category-ai-!cn"),
      // Stripe 支付与风控域名：与 AI 共用同一出口，避免 AI 走家宽而付款走机场触发风控。
      stripe: siteProvider("stripe"),
      // Claude Code 用 NTP 判时区；须与 AI 同出口。含 time.apple.com / 阿里云 NTP，须排在 applecn/cn 前。
      ntp: siteProvider("category-ntp"),
      // 海外 AI 全集（VPSDance 多源合并去重，含 Cursor / OpenAI / Claude 等）。
      // 用 global.yaml 不用 all.yaml，避免国内 AI 被送进代理组。
      aiglobal: {
        type: "http",
        behavior: "classical",
        format: "yaml",
        interval: 86400,
        path: "./ruleset/ai-global.yaml",
        url: "https://cdn.jsdelivr.net/gh/VPSDance/ai-proxy-rules@main/rules/clash/global.yaml",
        ...(providerProxy ? { proxy: providerProxy } : {}),
      },
      applecn: siteProvider("apple-cn"),
      apple: siteProvider("apple"),
      // MetaCubeX geosite 使用 microsoft@cn / azure@cn（不是 *-cn 文件名）
      microsoftcn: siteProvider("microsoft@cn"),
      azurecn: siteProvider("azure@cn"),
      microsoft: siteProvider("microsoft"),
      netflix: siteProvider("netflix"),
      disney: siteProvider("disney"),
      youtube: siteProvider("youtube"),
      spotify: siteProvider("spotify"),
      // 成人整包；挂流媒体。须在下方 proxy（geolocation-!cn）之前命中。
      porn: siteProvider("category-porn"),
      // 推送 / B 站 / 游戏（借鉴 ACL4SSR 粒度，规则源仍用 MetaCubeX）。
      googlefcm: siteProvider("googlefcm"),
      google: siteProvider("google"),
      googleip: ipProvider("google"),
      // Drive 桌面端进程/域名；classical，挂 Google 组（不进网盘组）。
      googledrive: bmProvider("GoogleDrive"),
      bilibili: siteProvider("bilibili"),
      ...Object.fromEntries(
        GAME_SITES.map((name) => [name, siteProvider(name)]),
      ),
      // 国外网盘：blackmatrix7 classical；provider 名小写，与下方 RULE-SET 对应。
      ...Object.fromEntries(
        CLOUD_RULES.map((name) => [name.toLowerCase(), bmProvider(name)]),
      ),
      proxy: siteProvider("geolocation-!cn"),
      cn: siteProvider("cn"),
      cnip: ipProvider("cn"),
      telegram: siteProvider("telegram"),
      telegramip: ipProvider("telegram"),
    },

    "proxy-groups": hasNodes
      ? buildProxyGroups(G, URL_TEST, usableNodes, regionGroups, regionNames)
      : buildRejectGroups(G),

    rules: [
      "DOMAIN,clash.razord.top,DIRECT",
      "DOMAIN,yacd.metacubex.one,DIRECT",

      "DOMAIN-KEYWORD,httpdns,REJECT",
      // App HTTP DNS / 部分内置安全 DNS 域名关键字（子串；过宽误伤时再收窄）。
      "DOMAIN-KEYWORD,-httpdns-,REJECT",
      "DOMAIN-KEYWORD,dns-query,REJECT",
      // 拦截应用/系统层 DoT(TCP/853) 与 DoQ(UDP/853)，防绕过 fake-ip；不影响 mihomo 内置 bootstrap。
      "DST-PORT,853,REJECT",

      // 第三方公共 DoH/DoT/DNS IP：名单尽量全；普通站 HTTP/3 仍走后续规则分流。
      ...buildDohRejectRules(DOH_BLOCK_SUFFIXES, DOH_BLOCK_IPS),

      "RULE-SET,private,DIRECT",
      "RULE-SET,privateip,DIRECT,no-resolve",
      // 局域网/链路本地 IPv6 已在上方 privateip 放行；其余公网裸 IPv6 一律阻断，
      // 防止硬编码 IPv6 / WebRTC IPv6 旁路泄露，也避免打向不支持 IPv6 的代理节点（不影响 IPv4）。
      "IP-CIDR6,::/0,REJECT,no-resolve",

      // Roxy 浏览器：私网已在上方放行，其余流量一律进节点选择。
      ...ROXY_PROXY,

      // 远控软件优先直连：必须位于下方 STUN 代理规则之前，
      // 否则打洞流量会被全局规则截走。
      ...REMOTE_DESKTOP_DIRECT,

      // 可信 P2P 应用特批直连：必须位于下方 STUN 代理规则之前，
      // 否则 Parsec 等应用的打洞流量会被全局规则截走。
      ...buildTrustedP2PRules(TRUSTED_P2P),

      // WebRTC/STUN/TURN 前置拦截（两端统一 REJECT）：彻底避免真实公网 IP 泄露与 AI 组跨区 IP 分裂；
      // 远控/Parsec 与 Roxy 均已排在上方放行/分流，不受影响。
      // 已移除 DOMAIN-KEYWORD,stun（子串匹配会误伤 stunning-* 等无关域名），RULE-SET,stun 已覆盖真实 STUN 域名；
      // 端口段不限协议（同时覆盖 UDP STUN 与 TCP TURN 回退）：3478-3481、5349-5350、19302-19309。
      "RULE-SET,stun,REJECT",
      "DST-PORT,3478-3481,REJECT",
      "DST-PORT,5349-5350,REJECT",
      "DST-PORT,19302-19309,REJECT",

      // Claude Helper 绕过 fake-ip 直连真 IP；VPSDance 只有精确名 Claude，对不上 Helper。
      // 先拦 UDP（防 QUIC 绕过或非 UDP 家宽超时），强制回落到稳定 TCP。
      // ^claude：Claude / Claude Helper / claude.exe。软路由上看不到对端进程，这两组空跑。
      "AND,((NETWORK,UDP),(PROCESS-NAME-REGEX,(?i)^claude)),REJECT",
      `PROCESS-NAME-REGEX,(?i)^claude,${G.ai}`,
      // Android 官方包名；本机 Clash 才能看到，软路由空跑。
      "AND,((NETWORK,UDP),(PROCESS-NAME,com.anthropic.claude)),REJECT",
      `PROCESS-NAME,com.anthropic.claude,${G.ai}`,

      // AI 与 Stripe 阻断 UDP（防 QUIC 绕过与非 UDP 家宽超时），强制走稳定 TCP。
      "AND,((NETWORK,UDP),(RULE-SET,ai)),REJECT",
      `RULE-SET,ai,${G.ai}`,
      "AND,((NETWORK,UDP),(RULE-SET,stripe)),REJECT",
      `RULE-SET,stripe,${G.ai}`,
      // 补齐 aiglobal 未全量覆盖的 Claude 遥测（*.statsig.com）与 hCaptcha 人机验证，
      // 与 AI 主站同出口并禁 UDP（QUIC），防止风控链路 IP 分裂。
      "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,statsig.com)),REJECT",
      `DOMAIN-SUFFIX,statsig.com,${G.ai}`,
      "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,hcaptcha.com)),REJECT",
      `DOMAIN-SUFFIX,hcaptcha.com,${G.ai}`,
      // NTP 为 UDP/123，切勿阻断 UDP；须在 applecn/microsoft/cn 之前，避免国内 NTP 直连暴露时区。
      `RULE-SET,ntp,${G.ai}`,
      `RULE-SET,netflix,${G.stream}`,
      `RULE-SET,disney,${G.stream}`,
      `RULE-SET,youtube,${G.stream}`,
      `RULE-SET,spotify,${G.stream}`,
      `RULE-SET,porn,${G.stream}`,
      `RULE-SET,telegram,${G.telegram}`,
      `RULE-SET,telegramip,${G.telegram},no-resolve`,
      // 海外 AI 全集：classical 线性匹配，置于流媒体/Telegram 之后免扫高频流量；
      // 置于 Apple/Google/Microsoft 之前，防止 microsoft/google 集抢走 Copilot / Gemini / Cursor。
      // (NETWORK,UDP) 置前，TCP 流量直接短路，不重复扫 classical 规则；
      // 附 no-resolve 避免 classical 规则集内含 IP 规则时提前触发本地 DNS 解析。
      "AND,((NETWORK,UDP),(RULE-SET,aiglobal,no-resolve)),REJECT",
      `RULE-SET,aiglobal,${G.ai},no-resolve`,

      // B 站：默认直连；港台限定可在「哔哩哔哩」组选手动/地区节点（须在 proxy/cn 之前）。
      `RULE-SET,bilibili,${G.bilibili}`,

      // 游戏平台：须在 geolocation-!cn 之前；延迟敏感时可在「游戏」组内切 DIRECT。
      ...GAME_SITES.map((name) => `RULE-SET,${name},${G.game}`),

      // 国区 Apple / Microsoft 直连，避免全球规则集抢在 cn 前把国区流量送进策略组→节点选择。
      "RULE-SET,applecn,DIRECT",
      `RULE-SET,apple,${G.apple}`,
      "RULE-SET,microsoftcn,DIRECT",
      "RULE-SET,azurecn,DIRECT",
      // Google 一律进 Google 组；仅 YouTube→流媒体、Gemini→AI（规则已在更前）。
      // Drive classical 须在 geosite google 前以覆盖桌面端进程。
      // OneDrive 须在 microsoft 全球集之前，否则 sharepoint/onedrive 会被 Microsoft 组抢走。
      // 其余国外网盘亦置于 proxy 之前，便于单独选高速节点；
      // classical 规则集统一加 no-resolve（如 MEGA.yaml 含未标 no-resolve 的 IP-CIDR），防止拖慢/提前触发后续域名解析。
      `RULE-SET,googledrive,${G.google},no-resolve`,
      `RULE-SET,googlefcm,${G.google}`,
      ...CLOUD_RULES.map(
        (name) => `RULE-SET,${name.toLowerCase()},${G.cloud},no-resolve`,
      ),
      `RULE-SET,google,${G.google}`,
      `RULE-SET,googleip,${G.google},no-resolve`,
      `RULE-SET,microsoft,${G.microsoft}`,

      // 手动特例：强制直连（集中维护于顶部 MANUAL_DIRECT）。
      ...MANUAL_DIRECT,

      `RULE-SET,proxy,${G.select}`,

      // cn 规则集内容缺漏或缓存过期时，保证 .cn 域名仍然直连。
      // 注：兜不住「首次下载失败」——无缓存且下载失败时 mihomo 直接启动失败。
      "DOMAIN-SUFFIX,cn,DIRECT",
      "RULE-SET,cn,DIRECT",
      "RULE-SET,cnip,DIRECT,no-resolve",

      // 兜底统一走漏网之鱼（fail-closed，不含 DIRECT），避免未命中规则或边界 IP 泄露。
      `MATCH,${G.final}`,
    ],
  });

  // 已有展开节点时去掉动态源，避免与 proxies 双轨；无节点时保留，供上游 provider 继续供数。
  if (proxies.length > 0) {
    delete config["proxy-providers"];
  }

  if (isOpenClashMode(profileName)) {
    adaptForOpenClash(config);
  }

  return config;
}

// 判断是否为订阅里的说明/营销项（非真实节点）。
// 刻意收窄：避免「非官方」「Unofficial」「流量优化」「Telegram中继」「Channel Islands」等被误杀。
function isNonNodeName(name) {
  const n = String(name).trim();
  if (!n) return true;
  if (/https?:\/\//i.test(n)) return true;

  // 官方 / official：先剥掉否定前缀，再匹配（对称处理中英文）。
  const nForOfficial = n.replace(/非官方/g, "").replace(/unofficial/gi, "");
  if (/官网|官方/.test(nForOfficial)) return true;
  if (/\bofficial\b/i.test(nForOfficial)) return true;

  // 社群入口：Telegram/TG 仅在「群/频道/客服」等语境下剔除，保留「Telegram中继」类节点。
  if (
    /t\.me|(?:加入)?\s*Telegram\s*(?:群|频道|频道组|客服|通知)|(?:加入)?\s*TG\s*(?:群|频道|客服)|电报群|微信|公众号|discord/i.test(
      n,
    )
  ) {
    return true;
  }

  // 英文 channel：不用裸 channel（会误伤 Channel Islands 等地名）；仅社群/订阅语境。
  if (
    /(?:telegram|tg|discord|join|subscribe|official)\s*channels?\b|\bchannels?\s*(?:invite|link|group)\b/i.test(
      n,
    )
  ) {
    return true;
  }

  // 英文 support：不用裸 support（会误伤节点名里的 Support）；仅客服/工单语境。
  if (
    /(?:customer|tech|technical|contact|help|online)\s*support\b|\bsupport\s*(?:group|channel|ticket|team)\b/i.test(
      n,
    )
  ) {
    return true;
  }

  // 流量/账单/营销说明：不用裸「流量」；中文「频道」仍剔（机场说明项），英文 channel 见上。
  return /网站|网址|地址|订阅|到期|过期|剩余|套餐|重置|距离|链接|机场|频道|群组|客服|通知|说明|教程|签到|邀请|返利|优惠|测试中|维护|离线|用完|耗尽|刷新|账号|密码|无法使用|流量重置|剩余流量|已用流量|可用流量|已用|可用|总量|加入|expire|traffic|surplus|quota|invite|website/i.test(
    n,
  );
}

// 收集订阅节点名称：只保留有 name 的真实节点。
function collectNodeNames(proxies) {
  const names = [];
  for (const proxy of proxies) {
    if (proxy && proxy.name && !isNonNodeName(proxy.name)) {
      names.push(proxy.name);
    }
  }
  return names;
}

// 构建可信 P2P 应用的直连规则：进程名 + 域名 + 可选端口，三类分别展开为 DIRECT 规则。
function buildTrustedP2PRules(p2p) {
  const rules = [];
  for (const proc of p2p.processes) {
    rules.push(`PROCESS-NAME,${proc},DIRECT`);
  }
  for (const domain of p2p.domains) {
    rules.push(`DOMAIN-SUFFIX,${domain},DIRECT`);
  }
  // 端口兜底用 AND 组合 UDP + 目标端口，绕过 PROCESS-NAME 对 UDP 可能失效的已知问题。
  for (const portRange of p2p.udpPorts) {
    rules.push(`AND,((NETWORK,UDP),(DST-PORT,${portRange})),DIRECT`);
  }
  return rules;
}

// 构建地区分组：每个节点只归入第一个命中的地区，避免 US-CA 等多重归属污染 url-test。
function buildRegionGroups(regionDefs, nodeNames) {
  const assigned = new Set();
  const groups = [];
  for (const region of regionDefs) {
    const nodes = [];
    for (const nodeName of nodeNames) {
      if (assigned.has(nodeName)) continue;
      if (region.re.test(nodeName)) {
        nodes.push(nodeName);
        assigned.add(nodeName);
      }
    }
    if (nodes.length > 0) {
      groups.push({ name: region.name, nodes });
    }
  }
  return groups;
}

// 地区外层 select 展示名：纯地区名（图标由 icon 字段提供）。
function regionSelectLabel(region) {
  return region.name;
}

// 地区内层 url-test 名：地区 + 自动；hidden，仅在地区组内可选。
function regionAutoLabel(region) {
  return region.name + "自动";
}

// 收集地区组名称：用于策略组引用。
function collectRegionNames(regionGroups) {
  const names = [];
  for (const region of regionGroups) {
    names.push(regionSelectLabel(region));
  }
  return names;
}

// 公共 DNS/DoH 拦截规则：域名后缀 + 纯解析器 IP 全端口 REJECT。
function buildDohRejectRules(suffixes, ips) {
  const rules = [];
  const seen = new Set();
  for (const suffix of suffixes) {
    const rule = `DOMAIN-SUFFIX,${suffix},REJECT`;
    if (seen.has(rule)) continue;
    seen.add(rule);
    rules.push(rule);
  }
  for (const ip of ips) {
    const rule = `IP-CIDR,${ip}/32,REJECT,no-resolve`;
    if (seen.has(rule)) continue;
    seen.add(rule);
    rules.push(rule);
  }
  return rules;
}

// 生成 domain 类型的 rule-provider 配置。
function buildSiteProvider(prefix, name, proxy) {
  const provider = {
    type: "http",
    behavior: "domain",
    format: "mrs",
    interval: 86400,
    path: `./ruleset/geosite-${name}.mrs`,
    url: `${prefix}/geosite/${name}.mrs`,
  };
  if (proxy) provider.proxy = proxy;
  return provider;
}

// 生成 ipcidr 类型的 rule-provider 配置。
function buildIpProvider(prefix, name, proxy) {
  const provider = {
    type: "http",
    behavior: "ipcidr",
    format: "mrs",
    interval: 86400,
    path: `./ruleset/geoip-${name}.mrs`,
    url: `${prefix}/geoip/${name}.mrs`,
  };
  if (proxy) provider.proxy = proxy;
  return provider;
}

// blackmatrix7 Clash classical 规则集（yaml，可含 DOMAIN/IP/PROCESS）。
// folder 与文件名通常一致，如 PikPak/PikPak.yaml。
function buildBmClassicalProvider(prefix, folder, proxy) {
  const provider = {
    type: "http",
    behavior: "classical",
    format: "yaml",
    interval: 86400,
    path: `./ruleset/bm-${folder.toLowerCase()}.yaml`,
    url: `${prefix}/${folder}/${folder}.yaml`,
  };
  if (proxy) provider.proxy = proxy;
  return provider;
}

// 构建有节点时的策略组（双层 + hidden + icon；名称纯文字，图标走 icon 字段）。
// - 自动选择：全局 url-test，面板可见
// - 地区外层 select（可见，挂国旗 icon）：首项「地区自动」+ 该区节点
// - 地区内层 url-test（hidden: true）：只测该区，面板不单独展示
function buildProxyGroups(G, urlTest, usableNodes, regionGroups, regionNames) {
  const urlTestBase = {
    type: "url-test",
    url: urlTest,
    interval: 300,
    tolerance: 50,
    lazy: true,
  };

  // 功能组图标：Koolson/Qure 图标集（jsdelivr）；面板需支持 icon 字段（metacubexd/Verge）。
  const ICON = "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color";
  // 地区组国旗：circle-flags（HatScripts，MIT，圆形 SVG），按 ISO 3166-1 alpha-2 取。
  const FLAG =
    "https://cdn.jsdelivr.net/gh/HatScripts/circle-flags@gh-pages/flags";
  // 地区中文名 → ISO 代码（注意英国用 gb 不是 uk）。
  const REGION_ISO = {
    香港: "hk",
    台湾: "tw",
    日本: "jp",
    新加坡: "sg",
    美国: "us",
    韩国: "kr",
    英国: "gb",
    德国: "de",
    法国: "fr",
    荷兰: "nl",
    加拿大: "ca",
    澳大利亚: "au",
    泰国: "th",
    马来西亚: "my",
    越南: "vn",
    菲律宾: "ph",
    俄罗斯: "ru",
    土耳其: "tr",
    印度: "in",
  };

  // 跟总闸：节点选择优先（流媒体 / TG / Google / 网盘 / 微软 / 游戏）。
  const followSelect = [
    G.select,
    G.auto,
    ...regionNames,
    "DIRECT",
    ...usableNodes,
  ];
  // 严格代理（不含 DIRECT）：AI 与漏网之鱼共用，防误切直连。
  const strictProxy = [G.select, G.auto, ...regionNames, ...usableNodes];
  // 默认直连：Apple / B 站（需要时代理）。
  const directFirst = [
    "DIRECT",
    G.select,
    G.auto,
    ...regionNames,
    ...usableNodes,
  ];

  // 面板展示顺序：节点选择 / 自动选择 打底，功能组以 AI 为首。
  const groups = [
    {
      name: G.select,
      type: "select",
      icon: `${ICON}/Proxy.png`,
      proxies: [G.auto, ...regionNames, "DIRECT", ...usableNodes],
    },
    {
      name: G.auto,
      ...urlTestBase,
      icon: `${ICON}/Auto.png`,
      proxies: usableNodes,
    },
    {
      name: G.ai,
      type: "select",
      icon: `${ICON}/Bot.png`,
      // 保持 fail-closed：不提供 DIRECT；建议在面板中固定选为静态家宽节点。
      proxies: strictProxy,
    },
    {
      name: G.stream,
      type: "select",
      icon: `${ICON}/Streaming.png`,
      proxies: followSelect,
    },
    {
      name: G.telegram,
      type: "select",
      icon: `${ICON}/Telegram.png`,
      proxies: followSelect,
    },
    {
      // 默认跟节点选择。例外仅两条：YouTube→流媒体，Gemini→AI。
      name: G.google,
      type: "select",
      icon: `${ICON}/Google_Search.png`,
      proxies: followSelect,
    },
    {
      // 默认 DIRECT：国区已由 applecn 直连；海外 Apple 需代理时再改。
      name: G.apple,
      type: "select",
      icon: `${ICON}/Apple_2.png`,
      proxies: directFirst,
    },
    {
      // 默认跟节点选择：国区仍由 microsoftcn/azurecn 直连；GitHub/海外微软随总闸。
      name: G.microsoft,
      type: "select",
      icon: `${ICON}/Microsoft.png`,
      proxies: followSelect,
    },
    {
      name: G.cloud,
      type: "select",
      // Qure 无 Cloud.png；Download 表示大流量网盘用途。
      icon: `${ICON}/Download.png`,
      proxies: followSelect,
    },
    {
      // 默认直连；港澳台内容可切地区/节点。
      name: G.bilibili,
      type: "select",
      icon: `${ICON}/bilibili_2.png`,
      proxies: directFirst,
    },
    {
      // 默认跟节点选择；延迟敏感时可在组内改 DIRECT/地区。
      name: G.game,
      type: "select",
      icon: `${ICON}/Game.png`,
      proxies: followSelect,
    },
  ];

  for (const region of regionGroups) {
    const regionAuto = regionAutoLabel(region);
    const regionSelect = regionSelectLabel(region);
    groups.push({
      name: regionAuto,
      ...urlTestBase,
      proxies: region.nodes,
      // 仅作地区组内选项；需面板支持 hidden（metacubexd / Verge 等）
      hidden: true,
    });
    const regionGroup = {
      name: regionSelect,
      type: "select",
      proxies: [regionAuto, ...region.nodes],
    };
    const iso = REGION_ISO[region.name];
    if (iso) {
      regionGroup.icon = `${FLAG}/${iso}.svg`;
    }
    groups.push(regionGroup);
  }

  groups.push({
    name: G.final,
    type: "select",
    icon: `${ICON}/Final.png`,
    // 保持 fail-closed：不提供 DIRECT。
    proxies: strictProxy,
  });

  return groups;
}

// 构建无节点时的策略组：全部 fail-closed 到 REJECT。
function buildRejectGroups(G) {
  const ICON = "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color";
  return [
    {
      name: G.select,
      type: "select",
      icon: `${ICON}/Proxy.png`,
      proxies: ["REJECT"],
    },
    {
      // 无节点时保留组名，避免其它引用落空；国外 DoH 此时走 #节点选择 → REJECT。
      name: G.auto,
      type: "select",
      icon: `${ICON}/Auto.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.ai,
      type: "select",
      icon: `${ICON}/Bot.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.stream,
      type: "select",
      icon: `${ICON}/Streaming.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.telegram,
      type: "select",
      icon: `${ICON}/Telegram.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.google,
      type: "select",
      icon: `${ICON}/Google_Search.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.apple,
      type: "select",
      icon: `${ICON}/Apple_2.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.microsoft,
      type: "select",
      icon: `${ICON}/Microsoft.png`,
      proxies: ["REJECT"],
    },
    {
      name: G.cloud,
      type: "select",
      icon: `${ICON}/Download.png`,
      proxies: ["REJECT"],
    },
    {
      // 无节点时仍直连，避免 B 站/游戏被 REJECT。
      name: G.bilibili,
      type: "select",
      icon: `${ICON}/bilibili_2.png`,
      proxies: ["DIRECT"],
    },
    {
      name: G.game,
      type: "select",
      icon: `${ICON}/Game.png`,
      proxies: ["DIRECT"],
    },
    {
      name: G.final,
      type: "select",
      icon: `${ICON}/Final.png`,
      proxies: ["REJECT"],
    },
  ];
}

// 判断是否为 OpenClash 软路由模式：
// 1. SubStore 脚本链接参数（推荐）：.../config.js#mode=openclash → $arguments.mode
// 2. 调用方传入的 profileName 包含 openclash 时作为兜底。
function isOpenClashMode(profileName) {
  if (typeof $arguments !== "undefined" && $arguments && $arguments.mode) {
    return String($arguments.mode).trim().toLowerCase() === "openclash";
  }
  if (typeof profileName === "string" && /openclash/i.test(profileName)) {
    return true;
  }
  return false;
}

// OpenClash（OpenWrt 软路由）后置适配：以「不泄露 DNS / WebRTC」为底线。
// 保留内网直连（private/privateip）、全屋 DoH/DoT 拦截、STUN 拦截、NTP 代理（默认支持 UDP）与 MATCH fail-closed；
// 仅清理与 OpenClash 托管机制冲突或软路由侧无效的桌面端配置。
//
// 路由器侧必配前提（纯配置文件无法替代，已核对 OpenClash yml_change.sh）：
// 1. OpenWrt LAN 停用 IPv6 RA / DHCPv6 / NDP 代理，关闭防火墙软件/硬件流量卸载（及 TurboACC），
//    DHCP/DNS 仅本地解析含 /lan/local/localdomain/home.arpa/internal/；
// 2. OpenClash 面板开启：Fake-IP（TUN-混合）、UDP 转发、本地 DNS 劫持（使用 Dnsmasq 转发）、
//    停用 Dnsmasq 缓存、respect-rules（DNS 遵循规则）、启用流量嗅探 + 纯 IP 嗅探 + 自定义流量嗅探（openclash_custom_sniffer.yaml 补回 HTTP/TLS override-destination: true）；
// 3. OpenClash 面板关闭：仅允许常用端口流量、自定义上游 DNS、追加上游/默认/WAN 口 DNS、绕过中国大陆 IP、IPv6 流量代理、IPv6 DNS 解析；
//    匹配进程保持「不修改」（走 strict）或在面板显式选 off；
// 4. 无 RTC 软路由建议在 OpenClash 设 10–15s 启动延时，确保开机先完成 sysntpd 对时再启核。
function adaptForOpenClash(config) {
  // 1. TUN 交由 OpenClash 面板与防火墙脚本管理，避免 auto-route 与 OpenWrt 策略路由冲突。
  delete config.tun;

  // 2. OpenClash 默认不接管 IPv6；IPv6 旁路在 OpenWrt LAN 层封死，不靠 Clash 规则制造假安全感。
  config.ipv6 = false;

  // 3. 软路由不写 "off"：SubStore(YAML 1.2) 会输出裸 off，OpenClash Ruby(YAML 1.1) 读回后
  //    变成布尔 false，导致 mihomo 报 invalid find process mode。
  //    下方已移除所有 PROCESS-NAME 规则，保持 "strict" 按需查找同样不扫 /proc；
  //    若要显式写入 'off'，请在 OpenClash 面板「匹配进程」中直接选择 off。
  config["find-process-mode"] = "strict";

  // 4. DNS 适配 OpenWrt：防回环、保内网 hosts、兼容 bootstrap 校验，核心防泄露链路不变。
  if (config.dns) {
    config.dns["use-hosts"] = true;
    // 纯 IP bootstrap 兼容 OpenClash 校验且不依赖冷启动 TLS 校时；
    // 当前 CN_DOH / FOREIGN_DOH 均为纯 IP，正常路径不触发明文查询。
    config.dns["default-nameserver"] = ["223.5.5.5", "223.6.6.6"];

    // 去掉 proxy-server-nameserver 上的 #DIRECT：
    // mihomo 对 proxy-server-nameserver 本身固定以 respectRules=false 直连；
    // 而 OpenClash yml_change.sh 的 proxied_server_reg 白名单不含 DIRECT，保留 #DIRECT 会触发误判，
    // 导致 OpenClash 自动把 1.1.1.1#节点选择 和明文 223.5.5.5 拼进 proxy-server-nameserver。
    if (Array.isArray(config.dns["proxy-server-nameserver"])) {
      config.dns["proxy-server-nameserver"] = config.dns[
        "proxy-server-nameserver"
      ].map((entry) => String(entry).replace(/#DIRECT$/i, ""));
    }

    // 移除 system，避免 OpenWrt 下 mihomo → dnsmasq → mihomo DNS 回环（或被 OpenClash 预检移除）；
    // 局域网主机名交由 Dnsmasq 转发 + use-hosts + fake-ip-filter 本地解析。
    if (config.dns["nameserver-policy"]) {
      delete config.dns["nameserver-policy"]["rule-set:private"];
    }

    // 仅补齐内网/国内常见联网检测域名；绝不放 +.stun.* 或 NTP，保持 WebRTC 与时区防泄露。
    const extraFakeIpFilter = [
      "+.internal",
      "localhost.sec.qq.com",
      "connect.rom.miui.com",
      "connectivitycheck.platform.hicloud.com",
    ];
    const filter = Array.isArray(config.dns["fake-ip-filter"])
      ? config.dns["fake-ip-filter"]
      : [];
    for (const item of extraFakeIpFilter) {
      if (!filter.includes(item)) filter.push(item);
    }
    config.dns["fake-ip-filter"] = filter;
  }

  // 5. 规则集路径对齐 OpenClash 默认目录 ./rule_provider/，便于面板查看与清缓存；
  //    基础直连集取消强绑 url-test 组，避免冷启动或节点波动时拖死内核启动。
  if (config["rule-providers"]) {
    const bootstrapProviders = new Set(["private", "privateip", "cn", "cnip"]);
    for (const [key, provider] of Object.entries(config["rule-providers"])) {
      if (!provider || typeof provider !== "object") continue;
      if (typeof provider.path === "string") {
        provider.path = provider.path.replace(
          /^\.\/ruleset\//,
          "./rule_provider/",
        );
      }
      if (bootstrapProviders.has(key)) {
        delete provider.proxy;
      }
    }
  }

  // 6. 移除软路由无效的进程规则及 IPv6 阻断规则；
  //    保留 private/privateip 内网直连、DoH/DoT 拦截、STUN 拦截、NTP 走 AI 组与 MATCH fail-closed。
  if (Array.isArray(config.rules)) {
    config.rules = config.rules.filter(
      (rule) =>
        rule !== "IP-CIDR6,::/0,REJECT,no-resolve" &&
        !/\bPROCESS-NAME(?:-REGEX)?\b/.test(rule),
    );
  }
}
