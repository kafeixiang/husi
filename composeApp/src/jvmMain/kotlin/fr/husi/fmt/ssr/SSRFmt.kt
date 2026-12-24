package fr.husi.fmt.ssr

import fr.husi.fmt.singbox.NetworkList
import fr.husi.fmt.singbox.SingBoxConstants
import fr.husi.fmt.singbox.SingBoxOptions
import fr.husi.fmt.listable
import fr.husi.fmt.parseBoxOutbound
import fr.husi.ktx.JSONMap
import fr.husi.ktx.b64Decode
import fr.husi.ktx.b64EncodeUrlSafe

private val UDP_FALSE_VALUES = setOf("0", "false")
private val UDP_TRUE_VALUES = setOf("1", "true")

private fun Char.isPrintableSsrChar(): Boolean =
    code in 32..126 || code > 127 || this == '\t' || this == '\n' || this == '\r'

private fun String.ssrB64Encode(): String =
    encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')

private fun String.ssrB64Decode(): String {
    if (isBlank()) return ""
    var str = replace("-", "+").replace("_", "/")
    val remainder = str.length % 4
    if (remainder > 0) {
        str += "=".repeat(4 - remainder)
    }
    return try {
        val decodedStr = str.b64Decode().decodeToString()
        if (decodedStr.all(Char::isPrintableSsrChar)) decodedStr else this
    } catch (_: Exception) {
        this
    }
}

private fun parseSsrUdpFlag(rawValue: String): Boolean? {
    val raw = rawValue.trim().lowercase()
    val decoded = raw.ssrB64Decode().trim().lowercase()
    return when {
        raw in UDP_FALSE_VALUES || decoded in UDP_FALSE_VALUES -> false
        raw in UDP_TRUE_VALUES || decoded in UDP_TRUE_VALUES -> true
        else -> null
    }
}

fun parseSSR(rawUrl: String): SSRBean {
    val b64 = rawUrl.removePrefix("shadowsocksr://").removePrefix("ssr://").substringBefore("#")
    val decoded = b64.ssrB64Decode()
    if (decoded.isBlank()) throw IllegalArgumentException("Invalid SSR link: Base64 decode failed")

    val queryIndex = decoded.indexOf("/?")
    val mainPart = if (queryIndex >= 0) decoded.substring(0, queryIndex) else decoded
    val queryPart = if (queryIndex >= 0) decoded.substring(queryIndex + 2) else ""

    val parts = mainPart.split(":")
    if (parts.size < 6) throw IllegalArgumentException("Invalid SSR link: missing parts")

    val size = parts.size
    val rawHost = parts.subList(0, size - 5).joinToString(":")

    return SSRBean().apply {
        serverAddress = rawHost.removeSurrounding("[", "]")
        serverPort = parts[size - 5].toIntOrNull() ?: defaultPort
        protocol = parts[size - 4]
        method = parts[size - 3]
        obfs = parts[size - 2]
        password = parts[size - 1].ssrB64Decode()
        if (queryPart.isNotBlank()) {
            applySsrQueryParams(queryPart)
        }
    }
}

private fun SSRBean.applySsrQueryParams(queryPart: String) {
    for (param in queryPart.split("&")) {
        val key = param.substringBefore("=").lowercase()
        val rawValue = param.substringAfter("=")
        when (key) {
            "obfsparam", "obfs_param", "obfs-param", "obfsparameters",
            "obfs-host", "obfshost", "obfs_host",
            -> obfsParam = rawValue.ssrB64Decode()
            "protoparam", "protocol_param", "protocol-param", "protoparameters" -> {
                protocolParam = rawValue.ssrB64Decode()
            }
            "remarks", "name", "tag" -> name = rawValue.ssrB64Decode()
            "udp" -> parseSsrUdpFlag(rawValue)?.let { udp = it }
        }
    }
}

fun SSRBean.toUri(): String {
    val b64Pass = password.ssrB64Encode()
    val hostPart = if (':' in serverAddress && !serverAddress.startsWith("[")) {
        "[$serverAddress]"
    } else {
        serverAddress
    }
    val mainPart = "$hostPart:$serverPort:$protocol:$method:$obfs:$b64Pass"

    val queryParams = buildList {
        if (obfsParam.isNotBlank()) add("obfsparam=${obfsParam.ssrB64Encode()}")
        if (protocolParam.isNotBlank()) add("protoparam=${protocolParam.ssrB64Encode()}")
        if (name.isNotBlank()) add("remarks=${name.ssrB64Encode()}")
        if (!udp) add("udp=0")
    }

    val url = if (queryParams.isEmpty()) mainPart else "$mainPart/?${queryParams.joinToString("&")}"
    return "ssr://${url.ssrB64Encode()}"
}

fun JSONMap.parseSSR(): SSRBean = parseSSROutbound(this)

fun buildSingBoxOutboundSSRBean(bean: SSRBean): SingBoxOptions.Outbound_SSROptions {
    return SingBoxOptions.Outbound_SSROptions().apply {
        type = SingBoxConstants.TYPE_SSR
        server = bean.serverAddress
        server_port = bean.serverPort
        method = bean.method
        password = bean.password
        protocol = bean.protocol
        protocol_param = bean.protocolParam
        obfs = bean.obfs
        obfs_param = bean.obfsParam
        network = NetworkList(bean.network().split(",").filter { it.isNotBlank() })
    }
}

fun parseSSROutbound(json: JSONMap): SSRBean = SSRBean().apply {
    parseBoxOutbound(json) { key, value ->
        when (key) {
            "password" -> password = value.toString()
            "method" -> method = value.toString()
            "protocol" -> protocol = value.toString()
            "protocol_param" -> protocolParam = value.toString()
            "obfs" -> obfs = value.toString()
            "obfs_param" -> obfsParam = value.toString()
            "network" -> {
                listable<String>(value)?.let { net ->
                    udp = net.contains("udp")
                }
            }
        }
    }
}
