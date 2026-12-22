package fr.husi.fmt.clash

import fr.husi.fmt.AbstractBean

private val QX_PROXY_TYPES = setOf(
    "shadowsocks", "ss", "shadowsocksr", "ssr",
    "vmess", "vless", "trojan", "trojan-go", "trojango",
    "http", "socks5", "anytls",
)

fun isQuantumultXLine(line: String): Boolean {
    val equalsIdx = line.indexOf('=')
    if (equalsIdx <= 0) return false
    val left = line.substring(0, equalsIdx).trim().lowercase()
    if (left !in QX_PROXY_TYPES) return false
    val right = line.substring(equalsIdx + 1).trim()
    val firstToken = right.substringBefore(',').trim()
    return firstToken.contains(':') && firstToken.substringAfterLast(':').all { it.isDigit() }
}

fun parseQuantumultXSection(text: String): List<AbstractBean> =
    parseIniSection(text, "server_local", ::parseQuantumultXLine)

fun parseQuantumultXLine(line: String): AbstractBean? {
    val equalsIdx = line.indexOf('=')
    if (equalsIdx <= 0) return null
    var type = line.substring(0, equalsIdx).trim().lowercase()
    if (type !in QX_PROXY_TYPES) return null

    val right = line.substring(equalsIdx + 1).trim()
    val tokens = splitArgsRespectingQuotes(right)
    if (tokens.isEmpty()) return null

    val addrToken = tokens[0].trim()
    val colonIdx = addrToken.lastIndexOf(':')
    if (colonIdx <= 0) return null
    val server = addrToken.substring(0, colonIdx).trim().removeSurrounding("[", "]")
    val port = addrToken.substring(colonIdx + 1).trim().toIntOrNull() ?: return null

    val map = mutableMapOf<String, Any?>(
        "server" to server,
        "port" to port,
    )

    for (i in 1 until tokens.size) {
        val token = tokens[i]
        val sepIdx = token.indexOf('=').takeIf { it >= 0 } ?: token.indexOf(':')
        if (sepIdx <= 0) {
            val plain = token.unquoteLoose()
            if (type == "vmess" || type == "vless") {
                if (!map.containsKey("uuid")) map["uuid"] = plain
            } else if (type == "trojan") {
                if (!map.containsKey("password")) map["password"] = plain
            }
            continue
        }

        val k = token.substring(0, sepIdx).trim().lowercase()
        val v = token.substring(sepIdx + 1).trim().unquoteLoose()

        when (k) {
            "tag" -> map["name"] = v
            "uuid" -> map["uuid"] = v
            "method" -> map["cipher"] = v
            "password" -> {
                if (type == "vmess" || type == "vless") map["uuid"] = v
                else map["password"] = v
            }
            "flow" -> map["flow"] = v
            "username" -> map["username"] = v
            "ssr-protocol", "protocol" -> {
                type = "ssr"
                map["protocol"] = v
            }
            "ssr-protocol-param", "protocol-param", "protocol_param", "protocolparam" -> map["protocol-param"] = v
            "obfs" -> applyQxObfs(map, type, v)
            "obfs-host" -> {
                map["obfs-param"] = v
                map.getOrPutMap("ws-opts").getOrPutMap("headers")["Host"] = v
                map.getOrPutMap("plugin-opts")["host"] = v
            }
            "obfs-uri" -> map.getOrPutMap("ws-opts")["path"] = v
            "over-tls", "tls" -> if (v.isTruthy()) map["tls"] = true
            "tls-host" -> map["sni"] = v
            "tls-verification" -> if (v.isFalsy()) map["skip-cert-verify"] = true
            "tls-alpn" -> map["alpn"] = v
            "tls-fingerprint", "fp" -> map["client-fingerprint"] = v
            "udp-relay", "udp" -> map["udp"] = v.isTruthy(allowYes = true)
            "fast-open" -> if (v.isTruthy()) map["tfo"] = true
            "reality-base64-pubkey", "public-key", "pbk" -> {
                map.getOrPutMap("reality-opts")["public-key"] = v
                map["public-key"] = v
                map["tls"] = true
            }
            "reality-hex-shortid", "short-id", "sid" -> {
                map.getOrPutMap("reality-opts")["short-id"] = v
                map["short-id"] = v
            }
        }
    }

    map["type"] = type
    if (!map.containsKey("name")) {
        map["name"] = "$type-$server:$port"
    }

    return parseClashProxy(map)
}

private fun applyQxObfs(map: MutableMap<String, Any?>, type: String, v: String) {
    val isSsFamily = type == "ss" || type == "shadowsocks" || type == "ssr"
    when (v.lowercase()) {
        "ws", "websocket" -> map["network"] = "ws"
        "wss" -> {
            map["network"] = "ws"
            map["tls"] = true
        }
        "http" -> {
            if (isSsFamily) {
                map["obfs"] = "http"
                map["plugin"] = "obfs"
                map.getOrPutMap("plugin-opts")["mode"] = "http"
            } else {
                map["network"] = "http"
            }
        }
        "over-tls", "tls" -> {
            if (isSsFamily) {
                map["obfs"] = "tls"
                map["plugin"] = "obfs"
                map.getOrPutMap("plugin-opts")["mode"] = "tls"
            } else {
                map["tls"] = true
            }
        }
        else -> map["obfs"] = v
    }
}
