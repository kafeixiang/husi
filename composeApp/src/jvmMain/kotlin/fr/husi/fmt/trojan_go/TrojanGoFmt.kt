package fr.husi.fmt.trojan_go

import fr.husi.fmt.singbox.NetworkList
import fr.husi.fmt.singbox.SingBoxConstants
import fr.husi.fmt.singbox.SingBoxOptions
import fr.husi.fmt.singbox.toListable
import fr.husi.fmt.listable
import fr.husi.fmt.parseBoxOutbound
import fr.husi.fmt.parseBoxTLS
import fr.husi.ktx.JSONMap
import fr.husi.ktx.blankAsNull
import fr.husi.ktx.getBool
import fr.husi.ktx.getIntOrNull
import fr.husi.ktx.getObject
import fr.husi.ktx.getStr
import fr.husi.ktx.parseBoolean
import fr.husi.ktx.queryParameterNotBlank
import io.github.xchacha20_poly1305.kpuri.Url
import io.github.xchacha20_poly1305.kpuri.buildUrl
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

private val URL_USERINFO_REGEX = Regex("([a-zA-Z][a-zA-Z0-9+.\\-]*://)[^/@\\s]*@")

internal val TROJAN_GO_SS_METHODS = listOf(
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
)
private val TROJAN_GO_SS_METHOD_SET = TROJAN_GO_SS_METHODS.toSet()

fun maskUrlUserinfo(url: String): String {
    return URL_USERINFO_REGEX.replace(url, "$1[REDACTED]@")
}

internal fun formatTrojanGoShadowsocksEncryption(method: String, password: String): String =
    "ss;$method:$password"

internal fun TrojanGoBean.resolveShadowsocksEncryption(): Pair<String, String>? {
    if (encryption.startsWith("ss;")) {
        val rest = encryption.removePrefix("ss;")
        val colonIdx = rest.indexOf(':')
        val method = if (colonIdx >= 0) rest.substring(0, colonIdx) else rest
        val pass = if (colonIdx >= 0) rest.substring(colonIdx + 1) else ""
        return method to pass
    }
    if (ssMethod.isNotBlank() && ssPassword.isNotBlank()) {
        return ssMethod to ssPassword
    }
    return null
}

private fun Url.requireSingleQueryParam(
    name: String,
    multipleMessage: String,
    emptyMessage: String,
): String? {
    val values = queryParameterValues(name)
    if (values.isEmpty()) return null
    require(values.size == 1) { multipleMessage }
    val value = values[0]
    require(value.isNotEmpty()) { emptyMessage }
    return value
}

private fun parseTrojanGoEncryption(enc: String): Pair<String, String>? {
    val parts = enc.split(';', limit = 2)
    val provider = parts[0]
    require(provider == "ss" || provider == "none") {
        "unsupported encryption provider name: $provider"
    }
    if (provider != "ss") return null

    require(parts.size >= 2) { "missing ss password" }
    val ssParams = parts[1].split(':', limit = 2)
    require(ssParams.size >= 2) { "missing ss password" }
    val method = ssParams[0]
    val pass = ssParams[1]
    require(method in TROJAN_GO_SS_METHOD_SET) { "unsupported ss method: $method" }
    require(pass.isNotEmpty()) { "ss password cannot be empty" }
    return method to pass
}

fun parseTrojanGo(link: String): TrojanGoBean = TrojanGoBean().apply {
    val url = Url.parse(link)
    val scheme = url.scheme?.lowercase()
    if (scheme == "trojan") {
        require(link.contains("encryption=ss") || link.contains("plugin=trojan-go")) {
            "standard trojan link is not a trojan-go link"
        }
    } else {
        require(scheme == "trojan-go" || scheme == "trojango") {
            "url does not have a trojan-go:// scheme"
        }
    }

    val rawUser = url.username.orEmpty()
    require(rawUser.isNotEmpty()) { "no password specified" }
    require(url.encodedPassword == null) { "password possibly missing percentage encoding for colon" }
    password = rawUser

    val rawHost = url.host.orEmpty()
    require(rawHost.isNotEmpty()) { "host is empty" }
    serverAddress = rawHost

    val portStr = url.port
    serverPort = if (portStr.isNullOrEmpty()) {
        defaultPort
    } else {
        val p = portStr.toIntOrNull()
        require(p != null && p in 1..65535) { "invalid port $portStr" }
        p
    }

    name = url.fragment.orEmpty()

    sni = url.requireSingleQueryParam("sni", "multiple SNIs", "empty SNI")
        ?: url.requireSingleQueryParam("peer", "multiple SNIs", "empty SNI")
        ?: serverAddress

    type = url.requireSingleQueryParam("type", "multiple transport types", "empty transport type")
        ?.also { require(it == "original" || it == "ws") { "unknown transport type: $it" } }
        ?: "original"

    host = url.requireSingleQueryParam("host", "multiple hosts", "empty host") ?: serverAddress

    if (type == "ws") {
        val p = url.requireSingleQueryParam("path", "multiple paths", "empty path")
            ?: throw IllegalArgumentException("path is required in websocket")
        require(p.startsWith("/")) { "path must start with /" }
        path = p
    } else {
        val paths = url.queryParameterValues("path")
        if (paths.isNotEmpty() && paths[0].isNotEmpty()) {
            path = paths[0]
        }
    }

    val enc = url.requireSingleQueryParam("encryption", "multiple encryption fields", "empty encryption")
    if (enc != null) {
        val ssPair = parseTrojanGoEncryption(enc)
        encryption = enc
        if (ssPair != null) {
            ssMethod = ssPair.first
            ssPassword = ssPair.second
        }
    } else {
        encryption = "none"
    }

    url.requireSingleQueryParam("plugin", "multiple plugins", "empty plugin")?.let { plugin = it }

    val fpValues = url.queryParameterValues("fp").ifEmpty { url.queryParameterValues("fingerprint") }
    if (fpValues.isNotEmpty()) {
        require(fpValues.size == 1) { "multiple fingerprints" }
        require(fpValues[0].isNotEmpty()) { "empty fingerprint" }
        fingerprint = fpValues[0]
    }

    url.requireSingleQueryParam("alpn", "multiple alpn parameters", "empty alpn")?.let { alpn = it }

    tcpFastOpen = url.parseBoolean("tfo") || url.parseBoolean("fastopen") || url.parseBoolean("tcpFastOpen")
    mux = url.parseBoolean("mux")
    url.queryParameterNotBlank("concurrency")?.toIntOrNull()?.let {
        if (it > 0) muxConcurrency = it
    }
    allowInsecure = url.parseBoolean("allowInsecure")
}

fun TrojanGoBean.toUri(): String = buildUrl("trojan-go") {
    host = serverAddress
    if (serverPort in 1..65535) {
        port = serverPort.toString()
    }
    this@toUri.password.blankAsNull()?.let { username = it }

    sni.blankAsNull()?.let { addQueryParameter("sni", it) }
    if (this@toUri.type.isNotBlank() && this@toUri.type != "original") {
        addQueryParameter("type", this@toUri.type)
        if (this@toUri.type == "ws") {
            this@toUri.host.blankAsNull()?.let { addQueryParameter("host", it) }
            this@toUri.path.blankAsNull()?.let {
                val wsPath = if (it.startsWith("/")) it else "/$it"
                addQueryParameter("path", wsPath)
            }
        }
    }

    resolveShadowsocksEncryption()?.let { [method, pass] ->
        val encValue = if (encryption.startsWith("ss;")) encryption else formatTrojanGoShadowsocksEncryption(method, pass)
        addQueryParameter("encryption", encValue)
    }

    plugin.blankAsNull()?.let { addQueryParameter("plugin", it) }
    fingerprint.blankAsNull()?.let { addQueryParameter("fp", it) }
    alpn.blankAsNull()?.let { addQueryParameter("alpn", it) }

    if (tcpFastOpen) {
        addQueryParameter("tfo", "true")
    }

    if (mux) {
        addQueryParameter("mux", "true")
        if (muxConcurrency != 8) {
            addQueryParameter("concurrency", muxConcurrency.toString())
        }
    }

    if (allowInsecure) {
        addQueryParameter("allowInsecure", "true")
    }

    name.blankAsNull()?.let { fragment = it }
}.toString()

private fun buildTrojanGoTlsOptions(bean: TrojanGoBean): SingBoxOptions.OutboundTLSOptions =
    SingBoxOptions.OutboundTLSOptions().apply {
        enabled = true
        server_name = bean.sni.ifBlank { bean.serverAddress }
        insecure = bean.allowInsecure
        if (bean.fingerprint.isNotBlank()) {
            utls = SingBoxOptions.OutboundUTLSOptions().apply {
                enabled = true
                fingerprint = bean.fingerprint
            }
        }
        if (bean.alpn.isNotBlank()) {
            alpn = bean.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toListable()
        }
    }

private fun buildTrojanGoWsTransport(bean: TrojanGoBean): JsonObject {
    val wsHost = bean.host.ifBlank { bean.sni.ifBlank { bean.serverAddress } }
    return buildJsonObject {
        put("type", "ws")
        put("path", if (bean.path.startsWith("/")) bean.path else "/${bean.path}")
        if (wsHost.isNotBlank()) {
            put("headers", buildJsonObject { put("Host", wsHost) })
        }
    }
}

fun buildSingBoxOutboundTrojanGoBean(bean: TrojanGoBean): SingBoxOptions.Outbound_TrojanGoOptions {
    return SingBoxOptions.Outbound_TrojanGoOptions().apply {
        type = SingBoxConstants.TYPE_TROJAN_GO
        server = bean.serverAddress
        server_port = bean.serverPort
        password = bean.password
        network = NetworkList(bean.network().split(",").filter { it.isNotBlank() })
        tls = buildTrojanGoTlsOptions(bean)

        if (bean.tcpFastOpen) {
            tcp_fast_open = true
        }
        if (bean.type == "ws") {
            transport = buildTrojanGoWsTransport(bean)
        }
        bean.resolveShadowsocksEncryption()?.let { [method, pass] ->
            shadowsocks = SingBoxOptions.TrojanGoShadowsocksOptions().apply {
                enabled = true
                this.method = method
                this.password = pass
            }
        }
        if (bean.mux) {
            mux = SingBoxOptions.TrojanGoMuxOptions().apply {
                enabled = true
                concurrency = if (bean.muxConcurrency > 0) bean.muxConcurrency else 8
                idle_timeout = 60
            }
        }
        if (bean.plugin.isNotBlank()) {
            plugin = bean.plugin
        }
    }
}

@Suppress("UNCHECKED_CAST")
fun parseTrojanGoOutbound(json: JSONMap): TrojanGoBean = TrojanGoBean().apply {
    parseBoxOutbound(json) { key, value ->
        when (key) {
            "password" -> password = value.toString()
            "network" -> listable<String>(value)?.let { udp = it.contains("udp") }
            "tls" -> (value as? JSONMap)?.let { tlsMap ->
                val tlsOpts = parseBoxTLS(tlsMap)
                sni = tlsOpts.server_name.orEmpty()
                allowInsecure = tlsOpts.insecure ?: false
                tlsOpts.utls?.let {
                    if (it.enabled == true || !it.fingerprint.isNullOrBlank()) {
                        fingerprint = it.fingerprint.orEmpty()
                    }
                }
                tlsOpts.alpn?.let { alpn = it.joinToString(",") }
            }
            "tcp_fast_open" -> (value as? Boolean)?.let { tcpFastOpen = it }
            "transport" -> (value as? JSONMap)?.let { transportMap ->
                if (transportMap.getStr("type") == "ws") {
                    type = "ws"
                    path = transportMap.getStr("path").orEmpty()
                    transportMap.getObject("headers")?.let { headersMap ->
                        host = headersMap.getStr("Host").orEmpty()
                    }
                }
            }
            "shadowsocks" -> (value as? JSONMap)?.let { ssMap ->
                if (ssMap.getBool("enabled") == true) {
                    ssMethod = ssMap.getStr("method").orEmpty()
                    ssPassword = ssMap.getStr("password").orEmpty()
                    encryption = formatTrojanGoShadowsocksEncryption(ssMethod, ssPassword)
                }
            }
            "mux" -> (value as? JSONMap)?.let { muxMap ->
                if (muxMap.getBool("enabled") == true) {
                    mux = true
                    muxConcurrency = muxMap.getIntOrNull("concurrency") ?: 8
                }
            }
            "plugin" -> (value as? String)?.let { plugin = it }
        }
    }
}
