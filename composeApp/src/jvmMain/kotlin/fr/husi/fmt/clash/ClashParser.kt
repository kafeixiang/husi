package fr.husi.fmt.clash

import fr.husi.fmt.AbstractBean
import fr.husi.fmt.anytls.AnyTLSBean
import fr.husi.fmt.direct.DirectBean
import fr.husi.fmt.http.HttpBean
import fr.husi.fmt.hysteria.HysteriaBean
import fr.husi.fmt.juicity.JuicityBean
import fr.husi.fmt.masque.MASQUEBean
import fr.husi.fmt.mieru.MieruBean
import fr.husi.fmt.mieru.parseMieruHandshake
import fr.husi.fmt.mieru.parseMieruMux
import fr.husi.fmt.naive.NaiveBean
import fr.husi.fmt.shadowquic.ShadowQUICBean
import fr.husi.fmt.shadowsocks.ShadowsocksBean
import fr.husi.fmt.shadowsocks.pluginToLocal
import fr.husi.fmt.shadowtls.ShadowTLSBean
import fr.husi.fmt.snell.SnellBean
import fr.husi.fmt.socks.SOCKSBean
import fr.husi.fmt.ssh.SSHBean
import fr.husi.fmt.ssr.SSRBean
import fr.husi.fmt.trojan.TrojanBean
import fr.husi.fmt.trojan_go.TrojanGoBean
import fr.husi.fmt.trusttunnel.TrustTunnelBean
import fr.husi.fmt.tuic.TuicBean
import fr.husi.fmt.v2ray.StandardV2RayBean
import fr.husi.fmt.v2ray.VLESSBean
import fr.husi.fmt.v2ray.VMessBean
import fr.husi.fmt.v2ray.setTLS
import fr.husi.fmt.wireguard.DEFAULT_WIREGUARD_PORT
import fr.husi.fmt.wireguard.WireGuardBean
import fr.husi.fmt.wireguard.WireGuardPeer
import fr.husi.ktx.Logs
import fr.husi.ktx.blankAsNull
import fr.husi.ktx.kxs
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull

fun JsonElement.toAny(): Any = when (this) {
    is JsonObject -> mapValues { it.value.toAny() }
    is JsonArray -> map { it.toAny() }
    is JsonPrimitive -> {
        if (isString) content
        else booleanOrNull ?: longOrNull ?: doubleOrNull ?: content
    }
}

fun parseClashConfig(text: String): List<AbstractBean>? {
    val trimmed = text.trim()
    if (trimmed.isEmpty()) return null

    // 1. Quantumult X configuration ([server_local] section)
    if (trimmed.contains("[server_local]", ignoreCase = true)) {
        val qxBeans = parseQuantumultXSection(trimmed)
        if (qxBeans.isNotEmpty()) return qxBeans
    }

    // 2. Surge / Shadowrocket / Loon configuration ([Proxy] section)
    if (trimmed.contains("[Proxy]", ignoreCase = true)) {
        val surgeBeans = parseSurgeSection(trimmed)
        if (surgeBeans.isNotEmpty()) return surgeBeans
    }

    // 3. Standalone Surge / Shadowrocket / Loon or Quantumult X line lists (single-pass count)
    var nonCommentCount = 0
    var qxCount = 0
    var surgeCount = 0
    for (raw in trimmed.lineSequence()) {
        val line = raw.trim()
        if (isCommentOrBlank(line)) continue
        nonCommentCount++
        if (isQuantumultXLine(line)) qxCount++
        if (isSurgeProxyLine(line)) surgeCount++
    }
    if (nonCommentCount > 0) {
        if (qxCount > 0 && qxCount.toDouble() / nonCommentCount >= 0.6) {
            val qxBeans = trimmed.lineSequence()
                .map { it.trim() }
                .filter { !isCommentOrBlank(it) }
                .mapNotNull { parseQuantumultXLine(it) }
                .toList()
            if (qxBeans.isNotEmpty()) return qxBeans
        }
        if (surgeCount > 0 && surgeCount.toDouble() / nonCommentCount >= 0.6) {
            val surgeBeans = trimmed.lineSequence()
                .map { it.trim() }
                .filter { !isCommentOrBlank(it) }
                .mapNotNull { parseSurgeLine(it) }
                .toList()
            if (surgeBeans.isNotEmpty()) return surgeBeans
        }
    }

    // 4. Clash / Mihomo YAML & JSON format
    val parsedObj = try {
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            kxs.parseToJsonElement(trimmed).toAny()
        } else {
            YamlParser.parse(trimmed)
        }
    } catch (e: Exception) {
        Logs.d("Clash parser failed to parse input", e)
        null
    } ?: return null

    val proxyMaps = extractClashProxyMaps(parsedObj) ?: return null
    if (proxyMaps.isEmpty()) return null

    val beans = proxyMaps.mapNotNull { parseClashProxy(it) }
    return beans.ifEmpty { null }
}

private fun extractClashProxyMaps(parsedObj: Any): List<Map<String, Any?>>? {
    val proxyMaps = mutableListOf<Map<String, Any?>>()
    when (parsedObj) {
        is Map<*, *> -> {
            @Suppress("UNCHECKED_CAST")
            val map = parsedObj as Map<String, Any?>
            if (map.containsKey("outbounds") || map.containsKey("endpoints")) {
                return null
            }
            val rawProxies = map["proxies"] ?: map["Proxy"]
            if (rawProxies is List<*>) {
                for (item in rawProxies) {
                    if (item is Map<*, *>) {
                        @Suppress("UNCHECKED_CAST")
                        proxyMaps.add(item as Map<String, Any?>)
                    }
                }
            } else if (map.containsKey("type") &&
                (map.containsKey("server") || map.containsKey("host")) &&
                !looksLikeSingBoxOutbound(map)
            ) {
                proxyMaps.add(map)
            }
        }
        is List<*> -> {
            for (item in parsedObj) {
                if (item is Map<*, *>) {
                    @Suppress("UNCHECKED_CAST")
                    val map = item as Map<String, Any?>
                    if (looksLikeSingBoxOutbound(map)) return null
                    proxyMaps.add(map)
                }
            }
        }
    }
    return proxyMaps
}

private fun looksLikeSingBoxOutbound(map: Map<String, Any?>): Boolean {
    if (map.containsKey("server_port") || map.containsKey("server_ports")) return true
    if (map["tls"] is Map<*, *> || map["transport"] is Map<*, *>) return true
    return false
}

fun parseClashProxy(map: Map<String, Any?>): AbstractBean? {
    val type = map.getStr("type")?.lowercase() ?: return null
    val name = map.getFirstStr("name", "tag") ?: ""
    val server = map.getFirstStr("server", "host") ?: ""
    val port = map.getInt("port") ?: 0

    val bean: AbstractBean = when (type) {
        "ss", "shadowsocks" -> parseShadowsocksProxy(map, name, server, port)
        "ssr", "shadowsocksr" -> parseSSRProxy(map, name, server, port)
        "vmess" -> parseVMessProxy(map, name, server, port)
        "vless" -> parseVLESSProxy(map, name, server, port)
        "trojan" -> {
            val isTrojanGoPlugin = map.getStr("plugin") == "trojan-go" ||
                map.getMap("trojan-go-opts") != null ||
                map.getMap("shadowsocks") != null ||
                map.getMap("ss-opts")?.getBool("enabled") == true
            if (isTrojanGoPlugin) {
                parseTrojanGoProxy(map, name, server, port)
            } else {
                parseTrojanProxy(map, name, server, port)
            }
        }
        "trojan-go", "trojango" -> parseTrojanGoProxy(map, name, server, port)
        "hysteria", "hysteria1" -> parseHysteriaProxy(map, name, server, port, HysteriaBean.PROTOCOL_VERSION_1)
        "hysteria2", "hy2" -> parseHysteriaProxy(map, name, server, port, HysteriaBean.PROTOCOL_VERSION_2)
        "tuic" -> parseTuicProxy(map, name, server, port)
        "juicity" -> parseJuicityProxy(map, name, server, port)
        "socks5", "socks", "socks4" -> parseSocksProxy(map, type, name, server, port)
        "http", "https" -> parseHttpProxy(map, type, name, server, port)
        "wireguard" -> parseWireGuardProxy(map, name, server, port)
        "snell" -> parseSnellProxy(map, name, server, port)
        "shadow-tls", "shadowtls" -> parseShadowTLSProxy(map, name, server, port)
        "anytls" -> parseAnyTLSProxy(map, name, server, port)
        "trusttunnel", "trust-tunnel" -> parseTrustTunnelProxy(map, name, server, port)
        "naive", "naiveproxy" -> parseNaiveProxy(map, name, server, port)
        "ssh" -> parseSSHProxy(map, name, server, port)
        "masque", "masque-surge" -> parseMASQUEProxy(map, name, server, port)
        "direct" -> DirectBean().apply { this.name = name }
        "shadowquic" -> parseShadowQUICProxy(map, name, server, port)
        "mieru" -> parseMieruProxy(map, name, server, port)
        else -> return null
    }

    bean.initializeDefaultValues()
    return bean
}

private fun AbstractBean.applyBasicEndpoint(name: String, server: String, port: Int) {
    this.name = name
    this.serverAddress = server
    this.serverPort = if (port > 0) port else defaultPort
}

private fun StandardV2RayBean.applyClashV2RayTransport(map: Map<String, Any?>) {
    val wsOpts = map.getMap("ws-opts")
    val wsPath = map.getStr("ws-path") ?: wsOpts?.getStr("path")
    val wsHeaders = wsOpts?.getMap("headers")
    if (wsPath != null) this.path = wsPath
    if (wsHeaders != null) {
        val host = wsHeaders.getFirstStr("Host", "host")
        if (host != null) this.host = host
    }

    val grpcOpts = map.getMap("grpc-opts")
    val serviceName = grpcOpts?.getFirstStr("grpc-service-name", "serviceName")
    if (serviceName != null) this.path = serviceName

    val h2Opts = map.getMap("h2-opts") ?: map.getMap("http-opts")
    if (h2Opts != null) {
        val h2Path = h2Opts.getStr("path")
        if (h2Path != null) this.path = h2Path
        val h2Host = h2Opts.getStr("host") ?: (h2Opts["host"] as? List<*>)?.firstOrNull()?.toString()
        if (h2Host != null) this.host = h2Host
    }
}

private fun parseShadowsocksProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): ShadowsocksBean = ShadowsocksBean().apply {
    applyBasicEndpoint(name, server, port)
    this.method = map.getFirstStr("cipher", "method") ?: ""
    this.password = map.getStr("password") ?: ""
    this.udpOverTcp = map.getBool("udp-over-tcp") ?: false

    val pluginStr = map.getStr("plugin")
    val pluginOpts = map.getMap("plugin-opts") ?: map.getMap("plugin_opts")
    if (pluginStr != null && pluginOpts != null) {
        val optsStr = pluginOpts.entries.joinToString(";") { "${it.key}=${it.value}" }
        this.plugin = "$pluginStr;$optsStr"
    } else if (pluginStr != null) {
        this.plugin = pluginStr
    }
    pluginToLocal()
}

private fun parseSSRProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): SSRBean = SSRBean().apply {
    applyBasicEndpoint(name, server, port)
    this.method = map.getFirstStr("cipher", "method") ?: ""
    this.password = map.getStr("password") ?: ""
    this.protocol = map.getFirstStr("protocol", "ssr-protocol") ?: ""
    this.protocolParam = map.getFirstStr("protocol-param", "protocolparam", "protocol_param", "ssr-protocol-param") ?: ""
    this.obfs = map.getStr("obfs") ?: ""
    this.obfsParam = map.getFirstStr("obfs-param", "obfsparam", "obfs_param", "obfs-host", "obfshost", "obfs_host") ?: ""
    val udpVal = map.getBool("udp") ?: map.getBool("udp-relay")
    if (udpVal != null) this.udp = udpVal
}

private fun parseVMessProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): VMessBean = VMessBean().apply {
    applyBasicEndpoint(name, server, port)
    this.uuid = map.getStr("uuid") ?: ""
    this.alterId = map.getInt("alterId") ?: map.getInt("aid") ?: 0
    this.security = map.getFirstStr("cipher", "security") ?: "auto"

    setTLS(map.getBool("tls") == true)
    map.getFirstStr("servername", "sni")?.let { this.sni = it }
    this.allowInsecure = map.getBool("skip-cert-verify") == true

    this.v2rayTransport = map.getStr("network") ?: "tcp"
    applyClashV2RayTransport(map)

    val realityOpts = map.getMap("reality-opts")
    if (realityOpts != null) {
        this.realityPublicKey = realityOpts.getStr("public-key") ?: ""
        this.realityShortID = realityOpts.getStr("short-id") ?: ""
    }

    map.getFirstStr("client-fingerprint", "fingerprint")?.let { this.utlsFingerprint = it }
    map.getAlpnCsv()?.let { this.alpn = it }
}

private fun parseVLESSProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): VLESSBean = VLESSBean().apply {
    applyBasicEndpoint(name, server, port)
    this.uuid = map.getFirstStr("uuid", "password") ?: ""
    this.flow = map.getStr("flow") ?: ""

    val tls = map.getBool("tls") == true ||
        map.containsKey("reality-opts") ||
        map.containsKey("public-key") ||
        map.containsKey("pbk")
    setTLS(tls)
    map.getFirstStr("servername", "sni")?.let { this.sni = it }
    this.allowInsecure = map.getBool("skip-cert-verify") == true

    this.v2rayTransport = map.getStr("network") ?: "tcp"
    applyClashV2RayTransport(map)

    val realityOpts = map.getMap("reality-opts")
    (realityOpts?.getStr("public-key") ?: map.getFirstStr("public-key", "pbk"))
        ?.let { this.realityPublicKey = it }
    (realityOpts?.getStr("short-id") ?: map.getFirstStr("short-id", "sid"))
        ?.let { this.realityShortID = it }

    map.getFirstStr("client-fingerprint", "fingerprint", "fp")?.let { this.utlsFingerprint = it }
    map.getAlpnCsv()?.let { this.alpn = it }

    when (map.getStr("packet-encoding")?.lowercase()) {
        "packetaddr" -> this.packetEncoding = StandardV2RayBean.PACKET_ENCODING_PACKETADDR
        "xudp" -> this.packetEncoding = StandardV2RayBean.PACKET_ENCODING_XUDP
        "none" -> this.packetEncoding = StandardV2RayBean.PACKET_ENCODING_NONE
    }
}

private fun parseTrojanProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): TrojanBean = TrojanBean().apply {
    applyBasicEndpoint(name, server, port)
    this.password = map.getStr("password") ?: ""
    map.getSni()?.let { this.sni = it }
    this.allowInsecure = map.getBool("skip-cert-verify") == true

    map.getStr("network")?.let { this.v2rayTransport = it }
    map.getMap("ws-opts")?.getStr("path")?.let { this.path = it }
    map.getMap("grpc-opts")?.getFirstStr("grpc-service-name", "serviceName")?.let { this.path = it }

    map.getFirstStr("client-fingerprint", "fingerprint")?.let { this.utlsFingerprint = it }
    map.getAlpnCsv()?.let { this.alpn = it }
}

private fun parseTrojanGoProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): TrojanGoBean = TrojanGoBean().apply {
    applyBasicEndpoint(name, server, port)
    this.password = map.getStr("password") ?: ""
    map.getSni()?.let { this.sni = it }
    this.allowInsecure = map.getBool("skip-cert-verify") == true

    map.getFirstStr("client-fingerprint", "fingerprint", "fp")?.let { this.fingerprint = it }
    map.getAlpnCsv()?.let { this.alpn = it }

    val trojanGoOpts = map.getMap("trojan-go-opts")
    val tfoVal = map.getBool("tfo")
        ?: map.getBool("fast-open")
        ?: trojanGoOpts?.getBool("tfo")
        ?: trojanGoOpts?.getBool("fast-open")
    if (tfoVal == true) this.tcpFastOpen = true
    val udpVal = map.getBool("udp") ?: trojanGoOpts?.getBool("udp")
    if (udpVal != null) this.udp = udpVal

    val tgOpts = trojanGoOpts ?: map.getMap("plugin-opts")
    val network = tgOpts?.getStr("mode") ?: map.getStr("network") ?: ""
    val wsOpts = map.getMap("ws-opts")
    if (network == "ws" || network == "websocket" || wsOpts != null) {
        this.type = "ws"
        (tgOpts?.getStr("path") ?: wsOpts?.getStr("path"))?.let { this.path = it }
        val wsHeaders = wsOpts?.getMap("headers")
        val wsHost = tgOpts?.getStr("host") ?: wsHeaders?.getFirstStr("Host", "host")
        if (wsHost != null) this.host = wsHost
    } else {
        this.type = "original"
    }

    val ssMap = map.getMap("shadowsocks") ?: map.getMap("ss-opts")
    if (ssMap != null && ssMap.getBool("enabled") != false) {
        this.ssMethod = ssMap.getStr("method") ?: "aes-128-gcm"
        this.ssPassword = ssMap.getStr("password") ?: ""
        this.encryption = "ss;${this.ssMethod}:${this.ssPassword}"
    } else {
        val enc = tgOpts?.getStr("encryption") ?: map.getStr("encryption")
        if (enc != null) {
            this.encryption = enc
            if (enc.startsWith("ss;")) {
                val ssPart = enc.removePrefix("ss;")
                this.ssMethod = ssPart.substringBefore(":")
                this.ssPassword = ssPart.substringAfter(":")
            }
        }
    }

    val pluginVal = tgOpts?.getStr("plugin") ?: map.getStr("plugin")?.takeIf { it != "trojan-go" }
    if (pluginVal != null) {
        this.plugin = pluginVal
    }

    val muxMap = map.getMap("mux")
    if (muxMap != null && muxMap.getBool("enabled") != false) {
        this.mux = true
        this.muxConcurrency = muxMap.getInt("concurrency") ?: muxMap.getInt("mux-concurrency") ?: 8
    } else if (tgOpts?.getBool("mux") == true || map.getBool("mux") == true) {
        this.mux = true
        this.muxConcurrency = tgOpts?.getInt("concurrency")
            ?: tgOpts?.getInt("mux-concurrency")
            ?: map.getInt("mux-concurrency")
            ?: 8
    }
}

private fun parseHysteriaProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
    version: Int,
): HysteriaBean = HysteriaBean().apply {
    this.name = name
    this.serverAddress = server
    this.serverPorts = map.getStr("ports") ?: (if (port > 0) port.toString() else "443")
    this.protocolVersion = version
    this.authPayload = if (version == HysteriaBean.PROTOCOL_VERSION_1) {
        map.getFirstStr("auth", "auth_str", "auth-str") ?: ""
    } else {
        map.getFirstStr("password", "auth") ?: ""
    }
    this.sni = map.getSni() ?: ""
    this.obfsType = map.getStr("obfs") ?: ""
    if (version == HysteriaBean.PROTOCOL_VERSION_2) {
        this.obfsPassword = map.getFirstStr("obfs-password", "obfs_password") ?: ""
    }
    this.allowInsecure = map.getBool("skip-cert-verify") == true
    map.getAlpnCsv()?.let { this.alpn = it }
}

private fun parseTuicProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): TuicBean = TuicBean().apply {
    applyBasicEndpoint(name, server, port)
    this.token = map.getFirstStr("token", "password") ?: ""
    this.uuid = map.getStr("uuid") ?: ""
    this.sni = map.getSni() ?: ""
    this.congestionController = map.getFirstStr("congestion-controller", "congestion_controller") ?: "bbr"
    this.udpRelayMode = map.getFirstStr("udp-relay-mode", "udp_relay_mode") ?: "native"
    this.zeroRTT = map.getBool("zero-rtt-handshake") ?: false
    this.allowInsecure = map.getBool("skip-cert-verify") == true
    map.getAlpnCsv()?.let { this.alpn = it }
}

private fun parseJuicityProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): JuicityBean = JuicityBean().apply {
    applyBasicEndpoint(name, server, port)
    this.uuid = map.getFirstStr("user_id", "uuid") ?: ""
    this.password = map.getFirstStr("pin", "password") ?: ""
    this.sni = map.getSni() ?: ""
    this.pinSHA256 = map.getStr("pinned-certchain-sha256") ?: ""
    this.allowInsecure = map.getBool("skip-cert-verify") == true
}

private fun parseSocksProxy(
    map: Map<String, Any?>,
    type: String,
    name: String,
    server: String,
    port: Int,
): SOCKSBean = SOCKSBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: ""
    this.password = map.getStr("password") ?: ""
    this.protocol = if (type == "socks4") SOCKSBean.PROTOCOL_SOCKS4 else SOCKSBean.PROTOCOL_SOCKS5
}

private fun parseHttpProxy(
    map: Map<String, Any?>,
    type: String,
    name: String,
    server: String,
    port: Int,
): HttpBean = HttpBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: ""
    this.password = map.getStr("password") ?: ""
    setTLS(type == "https" || map.getBool("tls") == true)
    map.getSni()?.let { this.sni = it }
}

private fun parseWireGuardProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): WireGuardBean = WireGuardBean().apply {
    this.name = name
    this.privateKey = map.getStr("private-key") ?: ""
    val rawPeers = map["peers"] as? List<*>
    if (!rawPeers.isNullOrEmpty()) {
        for (rawPeer in rawPeers) {
            val peerMap = rawPeer as? Map<*, *> ?: continue
            @Suppress("UNCHECKED_CAST")
            val typedPeerMap = peerMap as Map<String, Any?>
            val peerAddress = typedPeerMap.getFirstStr("server", "address") ?: ""
            val peerPort = typedPeerMap.getInt("port")?.takeIf { it in 1..65535 }
                ?: DEFAULT_WIREGUARD_PORT
            val peerPublicKey = typedPeerMap.getStr("public-key") ?: ""
            val peerPsk = typedPeerMap.getFirstStr("pre-shared-key", "preshared-key") ?: ""
            val peerReserved = formatWireGuardReserved(typedPeerMap["reserved"])
            if (peerAddress.isNotBlank() || peerPublicKey.isNotBlank()) {
                this.peers.add(
                    WireGuardPeer(
                        address = peerAddress,
                        port = peerPort,
                        publicKey = peerPublicKey,
                        preSharedKey = peerPsk,
                        reserved = peerReserved,
                    ),
                )
            }
        }
    }
    if (this.peers.isEmpty() && server.isNotBlank()) {
        this.peers.add(
            WireGuardPeer(
                address = server,
                port = port.takeIf { it in 1..65535 } ?: DEFAULT_WIREGUARD_PORT,
                publicKey = map.getStr("public-key") ?: "",
                preSharedKey = map.getFirstStr("pre-shared-key", "preshared-key") ?: "",
                reserved = formatWireGuardReserved(map["reserved"]),
            ),
        )
    }
    val ipVal = map["ip"] ?: map["ip-addresses"] ?: map["addresses"]
    if (ipVal is List<*>) {
        this.localAddress = ipVal.joinToString(",") { it.toString() }
    } else if (ipVal != null) {
        this.localAddress = ipVal.toString()
    }
    map.getInt("mtu")?.takeIf { it > 0 }?.let { this.mtu = it }
}

private fun formatWireGuardReserved(raw: Any?): String = when (raw) {
    is String -> raw
    is List<*> -> raw.joinToString(",") { it.toString().trim() }
    else -> ""
}

private fun parseSnellProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): SnellBean = SnellBean().apply {
    applyBasicEndpoint(name, server, port)
    this.psk = map.getFirstStr("psk", "password") ?: ""
    this.version = map.getInt("version") ?: SnellBean.VERSION_4
    val obfsOpts = map.getMap("obfs-opts")
    if (obfsOpts != null) {
        this.obfsMode = obfsOpts.getStr("mode") ?: ""
        this.obfsHost = obfsOpts.getStr("host") ?: ""
    }
}

private fun parseShadowTLSProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): ShadowTLSBean = ShadowTLSBean().apply {
    applyBasicEndpoint(name, server, port)
    this.password = map.getStr("password") ?: ""
    map.getSni()?.let { this.sni = it }
    this.protocolVersion = map.getInt("version") ?: 3
}

private fun parseAnyTLSProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): AnyTLSBean = AnyTLSBean().apply {
    applyBasicEndpoint(name, server, port)
    this.password = map.getStr("password") ?: ""
    this.serverName = map.getSni() ?: ""
    this.allowInsecure = map.getBool("skip-cert-verify") == true
    map.getAlpnCsv()?.let { this.alpn = it }
    map.getFirstStr("client-fingerprint", "fingerprint")?.let { this.utlsFingerprint = it }
}

private fun parseTrustTunnelProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): TrustTunnelBean = TrustTunnelBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: ""
    this.password = map.getStr("password") ?: ""
    this.serverName = map.getSni() ?: ""
    this.quic = map.getBool("quic") == true
    this.allowInsecure = map.getBool("skip-cert-verify") == true
    map.getAlpnCsv()?.let { this.alpn = it }
    map.getFirstStr("client-fingerprint", "fingerprint")?.let { this.utlsFingerprint = it }
}

private fun parseNaiveProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): NaiveBean = NaiveBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: ""
    this.password = map.getStr("password") ?: ""
    this.sni = map.getSni() ?: ""
    val isQuic = map.getBool("quic") == true || map.getStr("proto")?.lowercase() == "quic"
    this.proto = if (isQuic) NaiveBean.PROTO_QUIC else NaiveBean.PROTO_HTTPS
    this.insecureConcurrency = map.getInt("insecure-concurrency") ?: 0
    this.extraHeaders = map.getStr("extra-headers") ?: ""
}

private fun parseSSHProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): SSHBean = SSHBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: "root"
    this.password = map.getStr("password") ?: ""
    this.privateKey = map.getStr("private-key") ?: ""
    this.privateKeyPassphrase = map.getStr("passphrase") ?: ""
    this.publicKey = map.getStr("public-key") ?: ""
    this.authType = if (this.privateKey.isNotBlank()) SSHBean.AUTH_TYPE_PRIVATE_KEY else SSHBean.AUTH_TYPE_PASSWORD
}

private fun parseMASQUEProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): MASQUEBean = MASQUEBean().apply {
    applyBasicEndpoint(name, server, port)
    this.username = map.getStr("username") ?: ""
    this.password = map.getStr("password") ?: ""
    this.path = map.getStr("path") ?: ""
    this.serverName = map.getSni() ?: ""
    this.allowInsecure = map.getBool("skip-cert-verify") == true
    map.getAlpnCsv()?.let { this.alpn = it }
    map.getFirstStr("client-fingerprint", "fingerprint")?.let { this.utlsFingerprint = it }
}

private fun parseShadowQUICProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): ShadowQUICBean = ShadowQUICBean().apply {
    applyBasicEndpoint(name, server, port)
    this.password = map.getStr("password") ?: ""
    this.sni = map.getSni() ?: ""
}

private fun parseMieruProxy(
    map: Map<String, Any?>,
    name: String,
    server: String,
    port: Int,
): MieruBean = MieruBean().apply {
    applyBasicEndpoint(name, server, port)
    val portRangeVal = map.getFirstStrList(
        "port-range", "port_range", "server-ports", "server_ports", "port-ranges", "port_ranges",
    )
    if (!portRangeVal.isNullOrEmpty()) {
        this.serverPorts = portRangeVal.joinToString(",")
    } else {
        val rawPort = map.getStr("port")
        if (rawPort != null && (rawPort.contains("-") || rawPort.contains(","))) {
            this.serverPorts = rawPort
        }
    }
    this.username = map.getFirstStr("username", "user") ?: ""
    this.password = map.getFirstStr("password", "pass") ?: ""
    this.protocol = (map.getFirstStr("transport", "protocol") ?: "tcp").uppercase()
    map.getStr("multiplexing")?.let { parseMieruMux(it)?.let { mux -> this.serverMuxNumber = mux } }
    map.getFirstStr("handshake-mode", "handshake_mode")?.let {
        parseMieruHandshake(it)?.let { hs -> this.handshakeMode = hs }
    }
    map.getFirstStr("traffic-pattern", "traffic_pattern")?.let { this.trafficPattern = it }
    map.getInt("mtu")?.takeIf { it > 0 }?.let { this.mtu = it }
}

// ==================== Shared Helpers for Clash / Surge / Quantumult X ====================

internal fun isCommentOrBlank(trimmedLine: String): Boolean =
    trimmedLine.isEmpty() ||
        trimmedLine.startsWith("#") ||
        trimmedLine.startsWith(";") ||
        trimmedLine.startsWith("//")

internal fun parseIniSection(
    text: String,
    targetSection: String,
    lineParser: (String) -> AbstractBean?,
): List<AbstractBean> {
    var inTargetSection = false
    val beans = mutableListOf<AbstractBean>()

    for (rawLine in text.lineSequence()) {
        val line = rawLine.trim()
        if (isCommentOrBlank(line)) continue

        if (line.startsWith("[") && line.endsWith("]")) {
            val sectionName = line.substring(1, line.length - 1).trim()
            inTargetSection = sectionName.equals(targetSection, ignoreCase = true)
            continue
        }

        if (inTargetSection) {
            lineParser(line)?.let { beans.add(it) }
        }
    }
    return beans
}

internal fun splitArgsRespectingQuotes(input: String, delimiter: Char = ','): List<String> {
    val results = mutableListOf<String>()
    var inSingleQuote = false
    var inDoubleQuote = false
    var escape = false
    var bracketDepth = 0
    var braceDepth = 0
    var parenDepth = 0
    val current = StringBuilder()

    for (i in input.indices) {
        val c = input[i]
        if (escape) {
            current.append(c)
            escape = false
            continue
        }
        if (c == '\\' && inDoubleQuote) {
            escape = true
            current.append(c)
            continue
        }
        if (c == '\'' && !inDoubleQuote) {
            inSingleQuote = !inSingleQuote
            current.append(c)
            continue
        }
        if (c == '"' && !inSingleQuote) {
            inDoubleQuote = !inDoubleQuote
            current.append(c)
            continue
        }
        if (!inSingleQuote && !inDoubleQuote) {
            when (c) {
                '[' -> bracketDepth++
                ']' -> if (bracketDepth > 0) bracketDepth--
                '{' -> braceDepth++
                '}' -> if (braceDepth > 0) braceDepth--
                '(' -> parenDepth++
                ')' -> if (parenDepth > 0) parenDepth--
                delimiter -> {
                    if (bracketDepth == 0 && braceDepth == 0 && parenDepth == 0) {
                        results.add(current.toString().trim())
                        current.clear()
                        continue
                    }
                }
            }
        }
        current.append(c)
    }
    if (current.isNotBlank()) {
        results.add(current.toString().trim())
    }
    return results
}

@Suppress("UNCHECKED_CAST")
internal fun MutableMap<String, Any?>.getOrPutMap(key: String): MutableMap<String, Any?> =
    (this[key] as? MutableMap<String, Any?>)
        ?: mutableMapOf<String, Any?>().also { this[key] = it }

internal fun String.unquoteLoose(): String = removeSurrounding("\"").removeSurrounding("'")

internal fun String.isTruthy(allowYes: Boolean = false): Boolean =
    this == "true" || this == "1" || (allowYes && this == "yes")

internal fun String.isFalsy(): Boolean = this == "false" || this == "0" || this == "no"

private fun Map<String, Any?>.getStr(key: String): String? =
    this[key]?.toString()?.blankAsNull()

private fun Map<String, Any?>.getFirstStr(vararg keys: String): String? {
    for (key in keys) {
        getStr(key)?.let { return it }
    }
    return null
}

private fun Map<String, Any?>.getSni(): String? = getFirstStr("sni", "servername")

private fun Map<String, Any?>.getAlpnCsv(): String? = getStrList("alpn")?.joinToString(",")

private fun Map<String, Any?>.getFirstStrList(vararg keys: String): List<String>? {
    for (key in keys) {
        getStrList(key)?.let { return it }
    }
    return null
}

private fun Map<String, Any?>.getInt(key: String): Int? =
    when (val v = this[key]) {
        is Number -> v.toInt()
        is String -> v.toIntOrNull()
        else -> null
    }

private fun Map<String, Any?>.getBool(key: String): Boolean? =
    when (val v = this[key]) {
        is Boolean -> v
        is String -> v.lowercase().let { it == "true" || it == "1" || it == "yes" }
        is Number -> v.toInt() != 0
        else -> null
    }

@Suppress("UNCHECKED_CAST")
private fun Map<String, Any?>.getMap(key: String): Map<String, Any?>? =
    this[key] as? Map<String, Any?>

private fun Map<String, Any?>.getStrList(key: String): List<String>? =
    when (val v = this[key]) {
        is List<*> -> v.mapNotNull { it?.toString()?.blankAsNull() }
        is String -> v.split(",").mapNotNull { it.trim().blankAsNull() }
        else -> null
    }
