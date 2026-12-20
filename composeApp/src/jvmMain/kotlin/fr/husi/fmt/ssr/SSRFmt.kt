package fr.husi.fmt.ssr

import fr.husi.fmt.SingBoxConstants
import fr.husi.fmt.SingBoxOptions
import fr.husi.fmt.listable
import fr.husi.fmt.parseBoxOutbound
import fr.husi.ktx.JSONMap
import fr.husi.ktx.b64Decode
import fr.husi.ktx.b64EncodeUrlSafe
import fr.husi.ktx.getStr

private fun String.ssrB64Decode(): String {
    if (this.isBlank()) return ""
    var str = this.replace("-", "+").replace("_", "/")
    val remainder = str.length % 4
    if (remainder > 0) {
        str += "=".repeat(4 - remainder)
    }
    return try {
        val decodedBytes = str.b64Decode()
        val decodedStr = decodedBytes.decodeToString()
        if (decodedStr.all { it.code in 32..126 || it.code > 127 || it == '\t' || it == '\n' || it == '\r' }) {
            decodedStr
        } else {
            this
        }
    } catch (_: Exception) {
        this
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
    val cleanHost = if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
        rawHost.substring(1, rawHost.length - 1)
    } else {
        rawHost
    }

    return SSRBean().apply {
        serverAddress = cleanHost
        serverPort = parts[size - 5].toIntOrNull() ?: 8388
        protocol = parts[size - 4]
        method = parts[size - 3]
        obfs = parts[size - 2]
        password = parts[size - 1].ssrB64Decode()

        if (queryPart.isNotBlank()) {
            val params = queryPart.split("&")
            params.forEach { param ->
                val key = param.substringBefore("=")
                val rawValue = param.substringAfter("=")
                when (key.lowercase()) {
                    "obfsparam", "obfs_param", "obfs-param", "obfsparameters", "obfs-host", "obfshost", "obfs_host" -> {
                        obfsParam = rawValue.ssrB64Decode()
                    }
                    "protoparam", "protocol_param", "protocol-param", "protoparameters" -> {
                        protocolParam = rawValue.ssrB64Decode()
                    }
                    "remarks", "name", "tag" -> {
                        name = rawValue.ssrB64Decode()
                    }
                    "udp" -> {
                        val v = rawValue.trim()
                        val decodedV = v.ssrB64Decode().trim()
                        if (v == "0" || v.equals("false", ignoreCase = true) || decodedV == "0" || decodedV.equals("false", ignoreCase = true)) {
                            udp = false
                        } else if (v == "1" || v.equals("true", ignoreCase = true) || decodedV == "1" || decodedV.equals("true", ignoreCase = true)) {
                            udp = true
                        }
                    }
                }
            }
        }
    }
}

fun SSRBean.toUri(): String {
    val b64Pass = password.encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')
    val hostPart = if (serverAddress.contains(":") && !serverAddress.startsWith("[")) "[$serverAddress]" else serverAddress
    val mainPart = "$hostPart:$serverPort:$protocol:$method:$obfs:$b64Pass"

    val queryParams = mutableListOf<String>()
    if (obfsParam.isNotBlank()) queryParams.add("obfsparam=${obfsParam.encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')}")
    if (protocolParam.isNotBlank()) queryParams.add("protoparam=${protocolParam.encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')}")
    if (name.isNotBlank()) queryParams.add("remarks=${name.encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')}")
    if (!udp) queryParams.add("udp=0")

    val url = if (queryParams.isEmpty()) mainPart else "$mainPart/?${queryParams.joinToString("&")}"
    return "ssr://${url.encodeToByteArray().b64EncodeUrlSafe().trimEnd('=')}"
}

fun JSONMap.parseSSR(): SSRBean {
    return SSRBean().apply {
        serverAddress = getStr("server").orEmpty()
        serverPort = (this@parseSSR["server_port"] as? Number)?.toInt() ?: defaultPort
        password = getStr("password").orEmpty()
        method = getStr("method").orEmpty()
        protocol = getStr("protocol").orEmpty()
        protocolParam = getStr("protocol_param").orEmpty()
        obfs = getStr("obfs").orEmpty()
        obfsParam = getStr("obfs_param").orEmpty()
        name = getStr("tag").orEmpty()
        val net = (this@parseSSR["network"] as? List<*>)?.map { it.toString() }
        if (net != null) {
            udp = net.contains("udp")
        }
    }
}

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
        network = bean.network().split(",").toMutableList()
    }
}

fun parseSSROutbound(json: JSONMap): SSRBean = json.parseSSR().apply {
    parseBoxOutbound(json) { key, value ->
        when (key) {
            "password" -> password = value.toString()
            "method" -> method = value.toString()
            "protocol" -> protocol = value.toString()
            "protocol_param" -> protocolParam = value.toString()
            "obfs" -> obfs = value.toString()
            "obfs_param" -> obfsParam = value.toString()
            "network" -> {
                val net = listable<String>(value)
                if (net != null) {
                    udp = net.contains("udp")
                }
            }
        }
    }
}
