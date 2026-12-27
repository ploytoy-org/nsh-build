use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::OsString,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    path::Path,
    process::{Command, ExitCode, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const DEFAULT_PROXY_HOST: &str = "127.0.0.1";
const DEFAULT_PROXY_PORT: u16 = 5173;
const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const CLIENT_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_HEAD_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyRule {
    pub prefix: String,
    pub target: String,
}

impl ProxyRule {
    pub fn parse(raw: &str) -> Result<Self> {
        let (prefix_raw, target_raw) = raw
            .split_once('=')
            .with_context(|| format!("无效的 --proxy 参数 `{raw}`，应为 /前缀=http://主机:端口"))?;
        ensure!(
            prefix_raw.starts_with('/'),
            "无效的 --proxy 路径前缀 `{prefix_raw}`，必须以 `/` 开头"
        );
        ensure!(
            !prefix_raw
                .chars()
                .any(|c| c.is_whitespace() || c == '?' || c == '#'),
            "无效的 --proxy 路径前缀 `{prefix_raw}`，不能包含空白、`?` 或 `#`"
        );
        let prefix = prefix_raw.trim_end_matches('/').to_owned();
        ensure!(
            !prefix.is_empty(),
            "--proxy 路径前缀不能为根路径 `/`（根路径保留给 NSH Web 前端）"
        );

        let target_trimmed = target_raw.trim();
        let host_port = if let Some(rest) = target_trimmed.strip_prefix("http://") {
            rest
        } else if target_trimmed.contains("://") {
            bail!("--proxy 目标 `{target_raw}` 仅支持 http://主机:端口 或 主机:端口");
        } else {
            target_trimmed
        };
        let host_port = host_port.trim_end_matches('/');
        ensure!(
            !host_port.is_empty()
                && !host_port
                    .chars()
                    .any(|c| c.is_whitespace() || c == '/' || c == '?' || c == '#'),
            "无效的 --proxy 目标 `{target_raw}`，应为 http://主机:端口 或 主机:端口"
        );
        validate_host_port(host_port, target_raw)?;

        Ok(Self {
            prefix,
            target: host_port.to_owned(),
        })
    }

    pub fn matches(&self, request_target: &str) -> bool {
        let path = request_target
            .split(['?', '#'])
            .next()
            .unwrap_or(request_target);
        path == self.prefix
            || (path.starts_with(&self.prefix)
                && path.as_bytes().get(self.prefix.len()) == Some(&b'/'))
    }
}

fn validate_host_port(host_port: &str, raw: &str) -> Result<()> {
    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .with_context(|| format!("无效的 --proxy 目标 `{raw}`，缺少端口"))?;
        (h, p)
    } else {
        host_port
            .rsplit_once(':')
            .with_context(|| format!("无效的 --proxy 目标 `{raw}`，缺少端口"))?
    };
    ensure!(!host.is_empty(), "无效的 --proxy 目标 `{raw}`，缺少主机名");
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("无效的 --proxy 端口 `{port_str}`"))?;
    ensure!(port > 0, "无效的 --proxy 端口 `{port_str}`");
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyOptions {
    pub open: bool,
    pub host: String,
    pub port: u16,
    pub nsh_port: Option<u16>,
    pub nsh_args_has_port: bool,
    pub rules: Vec<ProxyRule>,
    pub nsh_args: Vec<OsString>,
}

/// 扫描参数中是否出现仅属于 `dev web` 代理的选项，用于在非 `dev web` 目标上给出清晰报错。
pub fn has_proxy_flags(args: &[OsString]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        let s = a.to_string_lossy();
        s == "--proxy"
            || s.starts_with("--proxy=")
            || s == "--nsh-port"
            || s.starts_with("--nsh-port=")
    })
}

/// 解析 `dev web` 的代理参数。未传 `--proxy` 时返回 `Ok(None)`，保持原有透传语义。
pub fn parse_options(args: &[OsString]) -> Result<Option<ProxyOptions>> {
    let split_at = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let head = &args[..split_at];
    let tail = if split_at < args.len() {
        &args[split_at + 1..]
    } else {
        &[]
    };

    let has_proxy = head.iter().any(|a| {
        let s = a.to_string_lossy();
        s == "--proxy" || s.starts_with("--proxy=")
    });
    let has_nsh_port = head.iter().any(|a| {
        let s = a.to_string_lossy();
        s == "--nsh-port" || s.starts_with("--nsh-port=")
    });
    if !has_proxy {
        ensure!(!has_nsh_port, "--nsh-port 仅可配合 --proxy 使用");
        return Ok(None);
    }

    let mut host = DEFAULT_PROXY_HOST.to_owned();
    let mut open = false;
    let mut port = DEFAULT_PROXY_PORT;
    let mut nsh_port: Option<u16> = None;
    let mut rules = Vec::new();
    let mut nsh_args = Vec::new();

    let mut i = 0;
    while i < head.len() {
        let token = head[i].to_string_lossy();
        if token == "--proxy" {
            let val = head
                .get(i + 1)
                .context("--proxy 缺少参数，应为 /前缀=http://主机:端口")?;
            rules.push(ProxyRule::parse(&val.to_string_lossy())?);
            i += 2;
        } else if let Some(val) = token.strip_prefix("--proxy=") {
            rules.push(ProxyRule::parse(val)?);
            i += 1;
        } else if token == "--open" {
            open = true;
            i += 1;
        } else if token == "--port" {
            let val = head.get(i + 1).context("--port 缺少端口号")?;
            port = parse_port(&val.to_string_lossy(), "--port")?;
            i += 2;
        } else if let Some(val) = token.strip_prefix("--port=") {
            port = parse_port(val, "--port")?;
            i += 1;
        } else if token == "--host" {
            let val = head.get(i + 1).context("--host 缺少监听地址")?;
            host = parse_host(&val.to_string_lossy())?;
            i += 2;
        } else if let Some(val) = token.strip_prefix("--host=") {
            host = parse_host(val)?;
            i += 1;
        } else if token == "--nsh-port" {
            let val = head.get(i + 1).context("--nsh-port 缺少端口号")?;
            nsh_port = Some(parse_port(&val.to_string_lossy(), "--nsh-port")?);
            i += 2;
        } else if let Some(val) = token.strip_prefix("--nsh-port=") {
            nsh_port = Some(parse_port(val, "--nsh-port")?);
            i += 1;
        } else {
            nsh_args.push(head[i].clone());
            i += 1;
        }
    }
    nsh_args.extend(tail.iter().cloned());

    let forwarded_port = extract_forwarded_port(&nsh_args)?;
    let nsh_args_has_port = forwarded_port.is_some();
    if let Some(fp) = forwarded_port {
        ensure!(
            nsh_port.is_none(),
            "请不要同时指定 --nsh-port 和透传给 nsh 的 --port"
        );
        nsh_port = Some(fp);
    }
    if let Some(np) = nsh_port {
        ensure!(
            np != port,
            "代理端口（{port}）与内部 NSH Web 服务端口（{np}）不能相同"
        );
    }

    // 更长前缀优先，避免 `/api` 抢先命中 `/api/v2`。
    rules.sort_by_key(|a| std::cmp::Reverse(a.prefix.len()));

    Ok(Some(ProxyOptions {
        open,
        host,
        port,
        nsh_port,
        nsh_args_has_port,
        rules,
        nsh_args,
    }))
}

fn parse_port(raw: &str, flag: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .with_context(|| format!("无效的 {flag} 端口号 `{raw}`"))?;
    ensure!(port > 0, "无效的 {flag} 端口号 `{raw}`");
    Ok(port)
}

fn parse_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "无效的 --host 地址");
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.parse::<IpAddr>().is_ok() {
        Ok(trimmed.to_owned())
    } else {
        bail!("无效的 --host 地址 `{raw}`，请传入 IP 地址或 localhost")
    }
}

fn extract_forwarded_port(args: &[OsString]) -> Result<Option<u16>> {
    let mut i = 0;
    while i < args.len() {
        let token = args[i].to_string_lossy();
        if token == "--port" {
            let val = args.get(i + 1).context("透传的 --port 缺少端口号")?;
            return Ok(Some(parse_port(&val.to_string_lossy(), "--port")?));
        }
        if let Some(val) = token.strip_prefix("--port=") {
            return Ok(Some(parse_port(val, "--port")?));
        }
        i += 1;
    }
    Ok(None)
}

fn allocate_free_port(avoid: u16) -> Result<u16> {
    for _ in 0..16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).context("无法分配内部 NSH Web 端口")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        if port != avoid && port != 8790 {
            return Ok(port);
        }
    }
    bail!("无法找到可用的内部 NSH Web 端口")
}

#[derive(Clone, Debug)]
struct ProxyDisplay {
    open_pending: Arc<AtomicBool>,
    host: String,
    port: u16,
    nsh_port: u16,
    rules: Vec<ProxyRule>,
}

impl ProxyDisplay {
    fn new(options: &ProxyOptions, nsh_port: u16) -> Self {
        Self {
            open_pending: Arc::new(AtomicBool::new(options.open)),
            host: options.host.clone(),
            port: options.port,
            nsh_port,
            rules: options.rules.clone(),
        }
    }

    fn browser_url(&self) -> String {
        let host = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_owned(),
            Ok(IpAddr::V6(ip)) if ip.is_unspecified() => "[::1]".to_owned(),
            Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
            _ => self.host.clone(),
        };
        format!("http://{host}:{}/", self.port)
    }

    fn is_wildcard_bind(&self) -> bool {
        self.host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified())
    }

    fn rules_summary(&self) -> String {
        self.rules
            .iter()
            .map(|r| format!("{} -> http://{}", r.prefix, r.target))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// 改写 `nsh run --target web` 的浏览器打开提示，让终端直接展示正确的代理入口地址。
fn rewrite_nsh_line(
    line: &str,
    cfg: &ProxyDisplay,
    open: impl FnOnce(&str) -> io::Result<()>,
) -> Option<String> {
    let nsh_suffix = format!(":{}", cfg.nsh_port);
    if let Some((_, prompt)) = line.split_once("open in a browser:")
        && let Some((_, address)) = prompt.split_once("http://")
        && address
            .split(['/', ' ', '\r', '\n', '\x1b'])
            .next()
            .is_some_and(|host| host.ends_with(&nsh_suffix))
    {
        let ending = if line.ends_with("\r\n") {
            "\r\n"
        } else if line.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        let url = cfg.browser_url();
        // stdout 和 stderr 共用一次打开机会，热更新和打开失败都不重试。
        if cfg.open_pending.swap(false, Ordering::Relaxed)
            && let Err(err) = open(&url)
        {
            eprintln!("无法自动打开浏览器（{err}），请手动访问 {url}");
        }
        return Some(format!(
            "→ open in a browser: {url}{ending}  proxy: {}, ui -> http://127.0.0.1:{}{ending}",
            cfg.rules_summary(),
            cfg.nsh_port
        ));
    }
    if line.contains("on this network:") && line.contains(&nsh_suffix) {
        if cfg.is_wildcard_bind() {
            let proxy_suffix = format!(":{}", cfg.port);
            return Some(line.replace(&nsh_suffix, &proxy_suffix));
        }
        return None;
    }
    Some(line.to_owned())
}

pub fn run(root: &Path, options: ProxyOptions) -> Result<ExitCode> {
    let listener = TcpListener::bind((options.host.as_str(), options.port)).with_context(|| {
        format!(
            "开发代理无法在 {} 监听端口 {}，请检查端口是否被占用",
            options.host, options.port
        )
    })?;

    let nsh_port = match options.nsh_port {
        Some(p) => p,
        None => allocate_free_port(options.port)?,
    };
    let nsh_upstream = format!("127.0.0.1:{nsh_port}");
    let display = ProxyDisplay::new(&options, nsh_port);

    let server = ProxyServer::start(listener, options.rules, nsh_upstream)?;

    eprintln!(
        "› nsh run · web (proxy {} · {}, ui -> http://127.0.0.1:{})",
        display.browser_url(),
        display.rules_summary(),
        display.nsh_port
    );

    let mut cmd = Command::new("nsh");
    cmd.current_dir(root)
        .args(["run", "--target", "web"])
        .args(&options.nsh_args);
    if !options.nsh_args_has_port {
        cmd.args(["--port", &nsh_port.to_string()]);
    }
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("无法运行 nsh，请检查 PATH")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let d1 = display.clone();
    let out_thread = stdout.map(|pipe| {
        thread::spawn(move || {
            forward_output(pipe, io::stdout(), &d1, |url| open::that_detached(url))
        })
    });
    let err_thread = stderr.map(|pipe| {
        thread::spawn(move || {
            forward_output(pipe, io::stderr(), &display, |url| open::that_detached(url))
        })
    });

    let status = child.wait().context("等待 nsh 退出失败")?;
    if let Some(t) = out_thread {
        let _ = t.join();
    }
    if let Some(t) = err_thread {
        let _ = t.join();
    }
    server.stop();

    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

fn forward_output<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    cfg: &ProxyDisplay,
    mut open: impl FnMut(&str) -> io::Result<()>,
) {
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        match buf_reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if let Some(out) = rewrite_nsh_line(&line, cfg, &mut open) {
                    let _ = writer.write_all(out.as_bytes());
                    let _ = writer.flush();
                }
            }
            Err(_) => break,
        }
    }
}

pub(crate) struct ProxyServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ProxyServer {
    pub(crate) fn start(
        listener: TcpListener,
        rules: Vec<ProxyRule>,
        nsh_upstream: String,
    ) -> Result<Self> {
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let rules = Arc::new(rules);
        let nsh_upstream = Arc::new(nsh_upstream);

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(client) = incoming else {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let rules = Arc::clone(&rules);
                let nsh_upstream = Arc::clone(&nsh_upstream);
                thread::spawn(move || {
                    handle_client(client, &rules, &nsh_upstream);
                });
            }
        });

        Ok(Self {
            local_addr,
            stop,
            handle: Some(handle),
        })
    }

    #[cfg(test)]
    pub(crate) fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub(crate) fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        // 用一次本地连接唤醒阻塞中的 accept()。
        let wake_ip = match self.local_addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        let _ = TcpStream::connect_timeout(
            &SocketAddr::new(wake_ip, self.local_addr.port()),
            Duration::from_millis(200),
        );
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn handle_client(mut client: TcpStream, rules: &[ProxyRule], nsh_upstream: &str) {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(CLIENT_HEAD_TIMEOUT));
    let Ok((req_head, req_leftover)) = read_http_head(&mut client, MAX_HTTP_HEAD_BYTES) else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let _ = client.set_read_timeout(None);

    let (start_line, headers) = parse_headers(&req_head);
    let start_str = String::from_utf8_lossy(&start_line);
    let mut parts = start_str.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let target_path = parts.next().unwrap_or("/");
    let upgrade = is_upgrade_request(&headers);

    let upstream_addr = rules
        .iter()
        .find(|rule| rule.matches(target_path))
        .map(|rule| rule.target.as_str())
        .unwrap_or(nsh_upstream);

    let Ok(mut upstream) = connect_upstream(upstream_addr, UPSTREAM_CONNECT_TIMEOUT) else {
        let body = b"Bad Gateway: upstream dev server not ready\n";
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = client.write_all(resp.as_bytes());
        let _ = client.write_all(body);
        let _ = client.flush();
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let _ = upstream.set_nodelay(true);

    let out_head = if upgrade {
        req_head
    } else {
        force_connection_close(&req_head)
    };
    if upstream.write_all(&out_head).is_err()
        || (!req_leftover.is_empty() && upstream.write_all(&req_leftover).is_err())
        || upstream.flush().is_err()
    {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    if upgrade {
        tunnel_bidirectional(client, upstream);
        return;
    }

    let Ok(mut client_reader) = client.try_clone() else {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut upstream_writer) = upstream.try_clone() else {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    };

    let req_body_thread = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });

    forward_http_response(&mut upstream, &mut client, &method);

    let _ = upstream.shutdown(Shutdown::Both);
    let _ = client.shutdown(Shutdown::Both);
    let _ = req_body_thread.join();
}

fn tunnel_bidirectional(mut client: TcpStream, mut upstream: TcpStream) {
    let Ok(mut client_r) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_w) = upstream.try_clone() else {
        return;
    };
    let t = thread::spawn(move || {
        let _ = io::copy(&mut client_r, &mut upstream_w);
        let _ = upstream_w.shutdown(Shutdown::Both);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    let _ = t.join();
}

fn forward_http_response(upstream: &mut TcpStream, client: &mut TcpStream, method: &str) {
    let mut buffered = Vec::new();
    loop {
        let _ = upstream.set_read_timeout(Some(UPSTREAM_HEAD_TIMEOUT));
        let Ok((resp_head, leftover)) =
            read_http_head_with_prefix(upstream, &mut buffered, MAX_HTTP_HEAD_BYTES)
        else {
            return;
        };
        let _ = upstream.set_read_timeout(None);

        let (start_line, resp_headers) = parse_headers(&resp_head);
        let status_code = parse_status_code(&start_line);

        // 1xx 临时响应（如 100 Continue）原样转发，继续读取最终响应头。
        if (100..200).contains(&status_code) && status_code != 101 {
            if client.write_all(&resp_head).is_err() || client.flush().is_err() {
                return;
            }
            buffered = leftover;
            continue;
        }

        if status_code == 101 {
            if client.write_all(&resp_head).is_err()
                || (!leftover.is_empty() && client.write_all(&leftover).is_err())
                || client.flush().is_err()
            {
                return;
            }
            let _ = io::copy(upstream, client);
            return;
        }

        let rewritten = force_connection_close(&resp_head);
        if client.write_all(&rewritten).is_err() {
            return;
        }

        if method.eq_ignore_ascii_case("HEAD") || status_code == 204 || status_code == 304 {
            let _ = client.flush();
            return;
        }

        let mut content_length: Option<u64> = None;
        let mut is_chunked = false;
        for (k, v) in &resp_headers {
            if k.eq_ignore_ascii_case(b"content-length") {
                if let Ok(text) = std::str::from_utf8(v) {
                    content_length = text.trim().parse::<u64>().ok();
                }
            } else if k.eq_ignore_ascii_case(b"transfer-encoding")
                && contains_ascii_ignore_case(v, b"chunked")
            {
                is_chunked = true;
            }
        }

        if let Some(total) = content_length
            && !is_chunked
        {
            let already = leftover.len() as u64;
            let take_from_leftover = total.min(already) as usize;
            if take_from_leftover > 0 && client.write_all(&leftover[..take_from_leftover]).is_err()
            {
                return;
            }
            let remaining = total.saturating_sub(take_from_leftover as u64);
            if remaining > 0 {
                let _ = io::copy(&mut upstream.take(remaining), client);
            }
            let _ = client.flush();
            return;
        }

        if !leftover.is_empty() && client.write_all(&leftover).is_err() {
            return;
        }
        let _ = client.flush();
        let _ = io::copy(upstream, client);
        let _ = client.flush();
        return;
    }
}

fn connect_upstream(target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "无法解析上游地址",
        ));
    }
    // Windows 上 localhost 常同时解析出 ::1 与 127.0.0.1，优先尝试 IPv4 避免无谓超时。
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("连接上游失败")))
}

fn read_http_head(stream: &mut TcpStream, max_bytes: usize) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    read_http_head_with_prefix(stream, &mut buf, max_bytes)
}

fn read_http_head_with_prefix(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_header_end(buf) {
            let split = pos + 4;
            let leftover = buf.split_off(split);
            let head = std::mem::take(buf);
            return Ok((head, leftover));
        }
        if buf.len() >= max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP 请求或响应头过大",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "连接在完整 HTTP 头到达前关闭",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

type HeaderList = Vec<(Vec<u8>, Vec<u8>)>;

fn parse_headers(head: &[u8]) -> (Vec<u8>, HeaderList) {
    let body = head.strip_suffix(b"\r\n\r\n").unwrap_or(head);
    let mut lines = body.split(|&b| b == b'\n');
    let start_line = lines
        .next()
        .unwrap_or_default()
        .strip_suffix(b"\r")
        .unwrap_or_default()
        .to_vec();
    let mut headers = Vec::new();
    for raw in lines {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = line[..colon].to_vec();
            let mut val = &line[colon + 1..];
            while let Some((first, rest)) = val.split_first() {
                if *first == b' ' || *first == b'\t' {
                    val = rest;
                } else {
                    break;
                }
            }
            headers.push((name, val.to_vec()));
        }
    }
    (start_line, headers)
}

fn parse_status_code(start_line: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(start_line);
    text.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn is_upgrade_request(headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
    headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case(b"upgrade") && !v.iter().all(|b| b.is_ascii_whitespace()))
            || (k.eq_ignore_ascii_case(b"connection") && contains_ascii_ignore_case(v, b"upgrade"))
    })
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn force_connection_close(head: &[u8]) -> Vec<u8> {
    let (start_line, headers) = parse_headers(head);
    let mut out = Vec::with_capacity(head.len() + 32);
    out.extend_from_slice(&start_line);
    out.extend_from_slice(b"\r\n");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(b"connection")
            || k.eq_ignore_ascii_case(b"keep-alive")
            || k.eq_ignore_ascii_case(b"proxy-connection")
        {
            continue;
        }
        out.extend_from_slice(&k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_proxy_rule_and_prefix_matching() {
        let api = ProxyRule::parse("/api=http://127.0.0.1:9999").unwrap();
        assert_eq!(api.prefix, "/api");
        assert_eq!(api.target, "127.0.0.1:9999");
        assert!(api.matches("/api"));
        assert!(api.matches("/api/"));
        assert!(api.matches("/api/auth/login"));
        assert!(api.matches("/api?ping=1"));
        assert!(!api.matches("/apiv2"));
        assert!(!api.matches("/"));

        let bare = ProxyRule::parse("/ws/=localhost:8080/").unwrap();
        assert_eq!(bare.prefix, "/ws");
        assert_eq!(bare.target, "localhost:8080");

        assert!(ProxyRule::parse("api=127.0.0.1:9999").is_err());
        assert!(ProxyRule::parse("/=127.0.0.1:9999").is_err());
        assert!(ProxyRule::parse("/api=https://127.0.0.1:9999").is_err());
        assert!(ProxyRule::parse("/api=127.0.0.1").is_err());
    }

    #[test]
    fn parse_options_preserves_passthrough_and_orders_rules() {
        assert!(parse_options(&os(&["--port", "8799"])).unwrap().is_none());
        assert!(parse_options(&os(&["--nsh-port", "8799"])).is_err());

        let opts = parse_options(&os(&[
            "--port",
            "5173",
            "--proxy",
            "/api=http://127.0.0.1:9999",
            "--proxy=/api/v2=http://127.0.0.1:9998",
            "--auto-reload",
            "--",
            "--verbose",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(opts.host, "127.0.0.1");
        assert_eq!(opts.port, 5173);
        assert_eq!(opts.rules[0].prefix, "/api/v2");
        assert_eq!(opts.rules[1].prefix, "/api");
        assert_eq!(opts.nsh_args, os(&["--auto-reload", "--verbose"]));

        // 代理端口与内部 NSH 端口冲突时拒绝。
        assert!(
            parse_options(&os(&[
                "--port",
                "8799",
                "--nsh-port",
                "8799",
                "--proxy",
                "/api=127.0.0.1:9999"
            ]))
            .is_err()
        );
    }

    #[test]
    fn proxy_consumes_open_only_before_separator() {
        let opts = parse_options(&os(&[
            "--open",
            "--proxy=/api=127.0.0.1:19999",
            "--",
            "--open",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(opts.nsh_args, os(&["--open"]));
    }

    #[test]
    fn proxy_opens_once_on_matching_ready_message_across_streams() {
        let opts = parse_options(&os(&[
            "--host=0.0.0.0",
            "--port=9999",
            "--proxy=/api=127.0.0.1:19999",
            "--open",
        ]))
        .unwrap()
        .unwrap();
        let cfg = ProxyDisplay::new(&opts, 8790);
        let mut urls = Vec::new();
        let mut log = Vec::new();
        let early = "building\n  on this network: http://192.168.1.5:8790/\n→ open in a browser: http://127.0.0.1:87901/\n";
        forward_output(early.as_bytes(), &mut log, &cfg, |_| panic!("尚未就绪"));
        let ready = "→ open in a browser: http://127.0.0.1:8790/\r\n";
        for stream in [cfg.clone(), cfg] {
            forward_output(ready.as_bytes(), &mut log, &stream, |url| {
                urls.push(url.to_owned());
                Err(io::Error::other("浏览器不可用"))
            });
        }
        assert_eq!(urls, ["http://127.0.0.1:9999/"]);
        assert_eq!(
            String::from_utf8(log)
                .unwrap()
                .matches("http://127.0.0.1:9999/")
                .count(),
            2
        );
    }

    #[test]
    fn proxy_does_not_open_by_default_or_for_forwarded_flag() {
        for tail in [&[][..], &["--", "--open"][..]] {
            let mut args = os(&["--proxy=/api=127.0.0.1:19999"]);
            args.extend(os(tail));
            let opts = parse_options(&args).unwrap().unwrap();
            let cfg = ProxyDisplay::new(&opts, 8790);
            forward_output(
                b"open in a browser: http://127.0.0.1:8790/\n".as_slice(),
                io::sink(),
                &cfg,
                |_| panic!("未启用自动打开"),
            );
        }
    }

    #[test]
    fn proxy_browser_url_brackets_ipv6_and_uses_matching_loopback() {
        for (host, expected) in [("::", "http://[::1]:5173/"), ("::1", "http://[::1]:5173/")] {
            let opts = parse_options(&os(&["--host", host, "--proxy=/api=127.0.0.1:19999"]))
                .unwrap()
                .unwrap();
            let cfg = ProxyDisplay::new(&opts, 8790);
            let mut log = Vec::new();
            forward_output(
                b"open in a browser: http://localhost:8790/\n".as_slice(),
                &mut log,
                &cfg,
                |_| unreachable!(),
            );
            assert!(String::from_utf8(log).unwrap().contains(expected));
        }
    }

    #[test]
    fn rewrites_nsh_browser_and_network_urls() {
        let rewrite_nsh_line =
            |line: &str, cfg: &ProxyDisplay| super::rewrite_nsh_line(line, cfg, |_| unreachable!());
        let local_cfg = ProxyDisplay {
            open_pending: Arc::new(AtomicBool::new(false)),
            host: "127.0.0.1".into(),
            port: 5173,
            nsh_port: 18799,
            rules: vec![ProxyRule::parse("/api=http://127.0.0.1:9999").unwrap()],
        };
        let rewritten =
            rewrite_nsh_line("→ open in a browser: http://127.0.0.1:18799/\n", &local_cfg).unwrap();
        assert!(rewritten.contains("http://127.0.0.1:5173/"));
        assert!(rewritten.contains("/api -> http://127.0.0.1:9999"));
        assert!(
            rewrite_nsh_line("  on this network: http://192.168.1.5:18799/\n", &local_cfg)
                .is_none()
        );
        assert_eq!(
            rewrite_nsh_line("✓ Built 3 Rust crates (700ms)\n", &local_cfg).as_deref(),
            Some("✓ Built 3 Rust crates (700ms)\n")
        );

        let lan_cfg = ProxyDisplay {
            host: "0.0.0.0".into(),
            ..local_cfg
        };
        assert_eq!(
            rewrite_nsh_line("  on this network: http://192.168.1.5:18799/\n", &lan_cfg).as_deref(),
            Some("  on this network: http://192.168.1.5:5173/\n")
        );
    }

    #[test]
    fn proxy_routes_http_keep_alive_host_stubborn_upstream_and_websocket() {
        let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_port = api_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in api_listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut stream = stream;
                    let Ok((head, _)) = read_http_head(&mut stream, 16384) else {
                        return;
                    };
                    let (start, headers) = parse_headers(&head);
                    let host = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(b"host"))
                        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default();
                    let start_s = String::from_utf8_lossy(&start);
                    if start_s.contains("/api/health") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                        );
                        let _ = stream.flush();
                        // 故意保持连接不关闭，验证代理按 204 立即结束。
                        thread::sleep(Duration::from_secs(2));
                    } else {
                        let body = format!("API:{start_s}:{host}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        thread::sleep(Duration::from_secs(2));
                    }
                });
            }
        });

        let ui_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ui_port = ui_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in ui_listener.incoming().flatten() {
                let mut stream = stream;
                let Ok((head, _)) = read_http_head(&mut stream, 16384) else {
                    continue;
                };
                let (start, headers) = parse_headers(&head);
                if is_upgrade_request(&headers) {
                    let _ = stream.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    );
                    let _ = stream.flush();
                    let mut buf = [0u8; 4];
                    if stream.read_exact(&mut buf).is_ok() {
                        let _ = stream.write_all(b"ECHO:");
                        let _ = stream.write_all(&buf);
                        let _ = stream.flush();
                    }
                    continue;
                }
                let start_s = String::from_utf8_lossy(&start);
                let body = format!("UI:{start_s}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = ProxyServer::start(
            proxy_listener,
            vec![ProxyRule::parse(&format!("/api=http://127.0.0.1:{api_port}")).unwrap()],
            format!("127.0.0.1:{ui_port}"),
        )
        .unwrap();
        let p = server.port();

        let started = std::time::Instant::now();
        // 1. 204 无响应体且上游不主动关闭时立即返回
        let r1 = send_raw(
            p,
            &format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: keep-alive\r\n\r\n"
            ),
        );
        assert!(r1.starts_with("HTTP/1.1 204 "), "{r1}");
        assert!(r1.contains("Connection: close"), "{r1}");

        // 2. /api/* 路由到 API 上游并保留 Host 头
        let r2 = send_raw(
            p,
            &format!(
                "GET /api/auth/me HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: keep-alive\r\n\r\n"
            ),
        );
        assert!(
            r2.contains(&format!("API:GET /api/auth/me HTTP/1.1:127.0.0.1:{p}")),
            "{r2}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));

        // 3. 非 /api 路径路由到 UI 上游
        let r3 = send_raw(
            p,
            &format!("GET /index.html HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
        );
        assert!(r3.contains("UI:GET /index.html HTTP/1.1"), "{r3}");

        // 4. WebSocket Upgrade 双向隧道
        let mut ws = TcpStream::connect(("127.0.0.1", p)).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        ws.write_all(
            format!("GET /_ws HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let (ws_head, _) = read_http_head(&mut ws, 4096).unwrap();
        assert!(ws_head.starts_with(b"HTTP/1.1 101 "));
        ws.write_all(b"PING").unwrap();
        let mut reply = [0u8; 9];
        ws.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ECHO:PING");

        server.stop();
    }

    fn send_raw(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }
}
