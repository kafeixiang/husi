package fr.husi.fmt.clash

import fr.husi.fmt.AbstractBean
import fr.husi.fmt.direct.DirectBean

private val SURGE_PROXY_TYPES = setOf(
    "ss", "shadowsocks", "ssr", "shadowsocksr",
    "vmess", "vless", "trojan", "trojan-go", "trojango",
    "hysteria", "hysteria1", "hysteria2", "hy2",
    "tuic", "snell", "wireguard",
    "socks5", "socks5-tls", "socks",
    "http", "https",
    "anytls", "trust-tunnel", "trusttunnel", "naive", "ssh", "masque",
    "mieru", "juicity", "shadowquic", "direct",
)

fun isSurgeProxyLine(line: String): Boolean {
    val equalsIdx = line.indexOf('=')
    if (equalsIdx <= 0) return false
    val right = line.substring(equalsIdx + 1).trim()
    val firstToken = right.substringBefore(',').trim().lowercase()
    if (firstToken == "direct") return true
    return firstToken in SURGE_PROXY_TYPES && right.contains(',')
}

fun parseSurgeSection(text: String): List<AbstractBean> =
    parseIniSection(text, "Proxy", ::parseSurgeLine)

fun parseSurgeLine(line: String): AbstractBean? {
    val equalsIdx = line.indexOf('=')
    if (equalsIdx <= 0) return null
    val tag = line.substring(0, equalsIdx).trim().unquoteLoose()
    val right = line.substring(equalsIdx + 1).trim()
    val tokens = splitArgsRespectingQuotes(right)
    if (tokens.isEmpty()) return null

    val type = tokens[0].trim().lowercase()
    if (type == "direct") {
        return DirectBean().apply {
            this.name = tag
            initializeDefaultValues()
        }
    }

    if (tokens.size < 3) return null
    val server = tokens[1].trim().unquoteLoose().removeSurrounding("[", "]")
    val port = tokens[2].trim().toIntOrNull() ?: 0

    val map = mutableMapOf<String, Any?>(
        "name" to tag,
        "type" to type,
        "server" to server,
        "port" to port,
    )

    for (argIndex in 3 until tokens.size) {
        val token = tokens[argIndex]
        val sepIdx = token.indexOf('=')
        if (sepIdx > 0) {
            val k = token.substring(0, sepIdx).trim().lowercase()
            val v = token.substring(sepIdx + 1).trim().unquoteLoose()
            applySurgeKeyValue(map, type, k, v)
        } else {
            applySurgePositionalArg(map, type, token.unquoteLoose())
        }
    }

    if (type == "https" || type == "socks5-tls") {
        map["tls"] = true
    }

    return parseClashProxy(map)
}

private fun applySurgeKeyValue(map: MutableMap<String, Any?>, type: String, k: String, v: String) {
    when (k) {
        "encrypt-method", "method" -> map["cipher"] = v
        "uuid" -> map["uuid"] = v
        "password" -> {
            if (type == "vmess" || type == "vless") map["uuid"] = v
            else map["password"] = v
        }
        "psk", "token" -> map["password"] = v
        "username" -> {
            if (type == "vmess" || type == "vless") map["uuid"] = v
            else map["username"] = v
        }
        "flow" -> map["flow"] = v
        "sni", "tls-host", "tls-name", "servername", "peer" -> map["sni"] = v
        "skip-cert-verify" -> map["skip-cert-verify"] = v.isTruthy(allowYes = true)
        "tls-verification" -> map["skip-cert-verify"] = v.isFalsy()
        "alpn" -> map["alpn"] = v
        "ws", "websocket" -> if (v.isTruthy()) map["network"] = "ws"
        "transport" -> map["network"] = v
        "ws-path", "path" -> map.getOrPutMap("ws-opts")["path"] = v
        "ws-headers", "headers" -> {
            val headersMap = mutableMapOf<String, Any?>()
            for (pair in v.split("|").flatMap { it.split(",") }) {
                val cIdx = pair.indexOf(':')
                if (cIdx > 0) {
                    headersMap[pair.substring(0, cIdx).trim()] = pair.substring(cIdx + 1).trim()
                }
            }
            map.getOrPutMap("ws-opts")["headers"] = headersMap
        }
        "host" -> map.getOrPutMap("ws-opts").getOrPutMap("headers")["Host"] = v
        "h2" -> if (v.isTruthy()) map["network"] = "h2"
        "h2-path" -> map.getOrPutMap("h2-opts")["path"] = v
        "h2-host" -> map.getOrPutMap("h2-opts")["host"] = v
        "grpc-service-name", "service-name", "servicename" -> {
            map.getOrPutMap("grpc-opts")["grpc-service-name"] = v
        }
        "tls", "over-tls", "reality" -> if (v.isTruthy()) map["tls"] = true
        "obfs" -> {
            if (type == "snell") {
                map.getOrPutMap("obfs-opts")["mode"] = v
            } else {
                map["obfs"] = v
                if (type == "ss" || type == "shadowsocks") {
                    map["plugin"] = "obfs"
                    map.getOrPutMap("plugin-opts")["mode"] = v
                }
            }
        }
        "obfs-host" -> {
            map["obfs-param"] = v
            map.getOrPutMap("obfs-opts")["host"] = v
            map.getOrPutMap("plugin-opts")["host"] = v
        }
        "obfs-uri" -> map.getOrPutMap("obfs-opts")["uri"] = v
        "shadow-tls-password" -> {
            map["plugin"] = "shadow-tls"
            map.getOrPutMap("plugin-opts")["password"] = v
        }
        "shadow-tls-sni" -> map.getOrPutMap("plugin-opts")["host"] = v
        "shadow-tls-version" -> map.getOrPutMap("plugin-opts")["version"] = v.toIntOrNull() ?: 2
        "download-bandwidth", "down" -> map["down"] = v
        "upload-bandwidth", "up" -> map["up"] = v
        "udp-relay", "udp" -> map["udp"] = v.isTruthy(allowYes = true)
        "tfo", "fast-open" -> if (v.isTruthy()) map["tfo"] = true
        "client-fingerprint", "fingerprint", "fp" -> map["client-fingerprint"] = v
        "version" -> map["version"] = v.toIntOrNull() ?: 0
        "congestion-controller" -> map["congestion-controller"] = v
        "udp-relay-mode" -> map["udp-relay-mode"] = v
        "public-key", "pbk" -> {
            map.getOrPutMap("reality-opts")["public-key"] = v
            map["public-key"] = v
            map["tls"] = true
        }
        "short-id", "sid" -> {
            map.getOrPutMap("reality-opts")["short-id"] = v
            map["short-id"] = v
        }
        "packet-encoding" -> map["packet-encoding"] = v
        "ip" -> map["ip"] = v
        "private-key" -> map["private-key"] = v
        "preshared-key" -> map["preshared-key"] = v
        "mtu" -> map["mtu"] = v.toIntOrNull() ?: 0
        "reserved" -> map["reserved"] = v
        "protocol" -> map["protocol"] = v
        "protocol-param", "protocol_param" -> map["protocol-param"] = v
        "quic" -> if (v.isTruthy()) map["quic"] = true
    }
}

private fun applySurgePositionalArg(map: MutableMap<String, Any?>, type: String, plain: String) {
    val keys = when (type) {
        "http", "https", "socks5", "socks5-tls" -> listOf("username", "password")
        "ss", "shadowsocks" -> listOf("cipher", "password")
        "ssr", "shadowsocksr" -> listOf("cipher", "password", "protocol", "protocol-param", "obfs", "obfs-param")
        "vmess", "vless" -> listOf("uuid")
        "trojan" -> listOf("password")
        else -> return
    }
    val nextKey = keys.firstOrNull { !map.containsKey(it) } ?: return
    map[nextKey] = plain
}
