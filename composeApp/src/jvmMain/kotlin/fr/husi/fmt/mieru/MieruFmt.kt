package fr.husi.fmt.mieru

import fr.husi.fmt.singbox.SingBoxConstants
import fr.husi.fmt.singbox.SingBoxOptions
import fr.husi.fmt.singbox.toListable
import fr.husi.fmt.parseBoxOutbound
import fr.husi.ktx.JSONMap
import fr.husi.ktx.blankAsNull
import fr.husi.ktx.isIpAddress
import fr.husi.ktx.kxs
import fr.husi.ktx.listByLineOrComma
import fr.husi.ktx.queryParameterNotBlank
import fr.husi.ktx.toJsonStringKxs
import fr.husi.logLevelString
import io.github.xchacha20_poly1305.kpuri.Url
import io.github.xchacha20_poly1305.kpuri.buildUrl
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

fun MieruBean.buildMieruConfig(port: Int, logLevel: Int): String {
    if (password.isEmpty()) error("mieru password is empty")
    val activeProfileName = name.ifBlank { "default" }
    val profile = buildProfileJson(activeProfileName)
    return buildJsonObject {
        put("activeProfile", activeProfileName)
        put("socks5Port", port)
        logLevel.takeIf { it > 0 }?.let {
            put("loggingLevel", logLevelString(it).uppercase())
        }
        putJsonObject("advancedSettings") { put("noCheckUpdate", true) }
        putJsonArray("profiles") { add(profile) }
    }.toJsonStringKxs()
}

private fun MieruBean.buildProfileJson(activeProfileName: String): JsonObject = buildJsonObject {
    put("profileName", activeProfileName)
    putJsonObject("user") {
        put("name", username)
        put("password", password)
    }
    putJsonArray("servers") {
        addJsonObject {
            put("portBindings", buildPortBindingsJson())
            // mieru refuses to parse a domain name in the ipAddress field.
            if (finalAddress.isIpAddress()) {
                put("ipAddress", finalAddress)
            } else {
                put("domainName", finalAddress)
            }
        }
    }
    if (mtu > 0) {
        put("mtu", mtu)
    }
    mieruMuxToString(serverMuxNumber)?.let { level ->
        putJsonObject("multiplexing") { put("level", level) }
    }
    put("handshakeMode", mieruHandshakeToString(handshakeMode) ?: "HANDSHAKE_STANDARD")
    trafficPattern.blankAsNull()?.let { pattern ->
        put(
            "trafficPattern",
            runCatching {
                pattern.parseMieruTrafficPattern()
            }.getOrElse { _ ->
                decodeMieruTrafficPattern(pattern)
            },
        )
    }
}

private fun MieruBean.buildPortBindingsJson(): JsonArray {
    val upperProtocol = protocol.uppercase()
    return buildJsonArray {
        if (serverPorts.isNotBlank()) {
            for (p in serverPorts.listByLineOrComma()) {
                val portNum = p.toIntOrNull()
                addJsonObject {
                    if (portNum != null) {
                        put("port", portNum)
                    } else {
                        put("portRange", p)
                    }
                    put("protocol", upperProtocol)
                }
            }
        } else {
            addJsonObject {
                put("port", finalPort)
                put("protocol", upperProtocol)
            }
        }
    }
}

private fun String.parseMieruTrafficPattern(): JsonElement {
    val root = kxs.parseToJsonElement(this) as? JsonObject
        ?: error("mieru traffic pattern is not a JSON object")
    return root["trafficPattern"] ?: root
}

private fun Url.firstQueryParameterNotBlank(vararg keys: String): String? {
    for (key in keys) {
        queryParameterNotBlank(key)?.let { return it }
    }
    return null
}

private fun Any.toCommaSeparatedString(): String =
    (this as? List<*>)?.joinToString(",") ?: toString()

private fun validateMieruPortToken(token: String) {
    val trimmed = token.trim()
    require(trimmed.isNotEmpty()) { "mieru port is empty" }
    if ('-' in trimmed) {
        val parts = trimmed.split('-')
        require(parts.size == 2) { "invalid mieru port range: $trimmed" }
        val start = parts[0].toIntOrNull()
        val end = parts[1].toIntOrNull()
        require(start != null && end != null && start in 1..65535 && end in 1..65535 && start <= end) {
            "invalid mieru port range: $trimmed"
        }
    } else {
        val port = trimmed.toIntOrNull()
        require(port != null && port in 1..65535) { "invalid mieru port: $trimmed" }
    }
}

fun parseMieru(link: String): MieruBean = MieruBean().apply {
    val url = Url.parse(link)
    serverAddress = url.host.orEmpty()
    val urlPortRaw = url.port?.takeIf { it.isNotBlank() }
    val urlPortNum = urlPortRaw?.let { raw ->
        raw.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("invalid mieru url port: $raw")
    }
    serverPort = urlPortNum ?: defaultPort
    username = url.username.orEmpty()
    password = url.password.orEmpty()

    val explicitPortParams = url.queryParameterValues("port").filter { it.isNotBlank() }
    require(explicitPortParams.size <= 1) { "multiple mieru port parameters are not supported" }

    val portParam = explicitPortParams.firstOrNull()
        ?: url.firstQueryParameterNotBlank("server_ports", "server-ports", "port_range", "port-range")
    if (!portParam.isNullOrBlank()) {
        for (token in portParam.listByLineOrComma()) {
            validateMieruPortToken(token)
        }
        val singlePort = portParam.takeUnless { '-' in it || ',' in it }?.toIntOrNull()
        if (singlePort != null) {
            if (urlPortNum != null && urlPortNum != singlePort) {
                throw IllegalArgumentException("conflicting mieru port: $urlPortNum vs $singlePort")
            }
            serverPort = singlePort
        } else {
            serverPorts = portParam
        }
    }

    val protocolParams = (url.queryParameterValues("transport") + url.queryParameterValues("protocol"))
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    require(protocolParams.size <= 1) { "multiple mieru protocol parameters are not supported" }
    val resolvedProtocol = protocolParams.firstOrNull()?.uppercase() ?: MieruBean.PROTOCOL_TCP
    require(resolvedProtocol == MieruBean.PROTOCOL_TCP || resolvedProtocol == MieruBean.PROTOCOL_UDP) {
        "unsupported mieru protocol: $resolvedProtocol"
    }
    protocol = resolvedProtocol

    serverMuxNumber = url.queryParameterNotBlank("multiplexing")
        ?.let(::parseMieruMux) ?: MieruBean.MUX_DEFAULT

    handshakeMode = url.firstQueryParameterNotBlank("handshake_mode", "handshake-mode")
        ?.let(::parseMieruHandshake) ?: MieruBean.HANDSHAKE_STANDARD

    trafficPattern = url.firstQueryParameterNotBlank("traffic_pattern", "traffic-pattern") ?: ""

    mtu = url.queryParameterNotBlank("mtu")?.toIntOrNull() ?: 0

    name = url.fragment?.takeIf { it.isNotBlank() }
        ?: url.queryParameterNotBlank("profile")
        ?: ""
}

fun MieruBean.toUri(): String = buildUrl("mierus") {
    this@toUri.username.blankAsNull()?.let { username = it }
    this@toUri.password.blankAsNull()?.let { password = it }
    host = serverAddress
    if (serverPort != 0 && serverPort != defaultPort) {
        port = serverPort.toString()
    }
    if (name.isNotBlank()) {
        addQueryParameter("profile", name)
    }
    val exportPort = if (serverPorts.isNotBlank()) serverPorts else serverPort.toString()
    addQueryParameter("port", exportPort)
    addQueryParameter("protocol", protocol.uppercase())
    if (serverMuxNumber > MieruBean.MUX_DEFAULT) {
        addQueryParameter("multiplexing", mieruMuxToString(serverMuxNumber))
    }
    if (handshakeMode != MieruBean.HANDSHAKE_DEFAULT) {
        addQueryParameter("handshake-mode", mieruHandshakeToString(handshakeMode))
    }
    if (mtu > 0) {
        addQueryParameter("mtu", mtu.toString())
    }
    trafficPattern.blankAsNull()?.let { pattern ->
        val base64TrafficPattern = if (pattern.startsWith("{")) {
            runCatching {
                encodeMieruTrafficPattern(pattern)
            }.getOrNull() ?: pattern
        } else {
            pattern
        }
        addQueryParameter("traffic-pattern", base64TrafficPattern)
    }
}.toString()

internal fun parseMieruMux(link: String): Int? = when (link.uppercase()) {
    "MULTIPLEXING_DEFAULT", "DEFAULT" -> MieruBean.MUX_DEFAULT
    "MULTIPLEXING_OFF", "OFF" -> MieruBean.MUX_OFF
    "MULTIPLEXING_LOW", "LOW" -> MieruBean.MUX_LOW
    "MULTIPLEXING_MIDDLE", "MIDDLE", "MULTIPLEXING_MEDIUM", "MEDIUM" -> MieruBean.MUX_MIDDLE
    "MULTIPLEXING_HIGH", "HIGH" -> MieruBean.MUX_HIGH
    else -> link.toIntOrNull()
}

internal fun mieruMuxToString(level: Int): String? = when (level) {
    // MUX_DEFAULT (0) is "not set": the field is omitted and mieru uses its default.
    MieruBean.MUX_LOW -> "MULTIPLEXING_LOW"
    MieruBean.MUX_MIDDLE -> "MULTIPLEXING_MIDDLE"
    MieruBean.MUX_HIGH -> "MULTIPLEXING_HIGH"
    MieruBean.MUX_OFF -> "MULTIPLEXING_OFF"
    else -> null
}

internal fun parseMieruHandshake(mode: String): Int? = when (mode.uppercase()) {
    "HANDSHAKE_DEFAULT", "DEFAULT" -> MieruBean.HANDSHAKE_DEFAULT
    "HANDSHAKE_STANDARD", "STANDARD", "1-RTT" -> MieruBean.HANDSHAKE_STANDARD
    "HANDSHAKE_NO_WAIT", "0-RTT", "NO_WAIT" -> MieruBean.HANDSHAKE_NO_WAIT
    else -> mode.toIntOrNull()
}

internal fun mieruHandshakeToString(mode: Int): String? = when (mode) {
    MieruBean.HANDSHAKE_DEFAULT -> "HANDSHAKE_DEFAULT"
    MieruBean.HANDSHAKE_STANDARD -> "HANDSHAKE_STANDARD"
    MieruBean.HANDSHAKE_NO_WAIT -> "HANDSHAKE_NO_WAIT"
    else -> null
}

fun buildSingBoxOutboundMieruBean(bean: MieruBean): SingBoxOptions.Outbound_MieruOptions {
    return SingBoxOptions.Outbound_MieruOptions().apply {
        type = SingBoxConstants.TYPE_MIERU
        server = bean.serverAddress
        if (bean.serverPorts.isNotBlank()) {
            server_ports = bean.serverPorts.listByLineOrComma().toListable()
        } else {
            server_port = bean.serverPort
        }
        transport = bean.protocol.uppercase()
        username = bean.username
        password = bean.password
        multiplexing = mieruMuxToString(bean.serverMuxNumber)
        handshake_mode = mieruHandshakeToString(bean.handshakeMode)
        // Legacy configs occasionally stored "1" as a placeholder; omit it when exporting.
        traffic_pattern = bean.trafficPattern.takeIf { it.isNotBlank() && it != "1" }
        mtu = bean.mtu.takeIf { it > 0 }
    }
}

fun parseMieruOutbound(json: JSONMap): MieruBean = MieruBean().apply {
    parseBoxOutbound(json) { key, value ->
        when (key) {
            "server_ports", "server-ports", "port_range", "port-range", "port_ranges", "port-ranges" -> {
                serverPorts = value.toCommaSeparatedString()
            }
            "port" -> {
                val strVal = value.toCommaSeparatedString()
                if ('-' in strVal || ',' in strVal) {
                    serverPorts = strVal
                } else {
                    strVal.toIntOrNull()?.let { serverPort = it }
                }
            }
            "transport" -> protocol = value.toString().uppercase()
            "username", "user" -> username = value.toString()
            "password", "pass" -> password = value.toString()
            "multiplexing" -> serverMuxNumber = parseMieruMux(value.toString()) ?: MieruBean.MUX_DEFAULT
            "handshake_mode", "handshake-mode" -> handshakeMode = parseMieruHandshake(value.toString()) ?: MieruBean.HANDSHAKE_DEFAULT
            "traffic_pattern", "traffic-pattern" -> trafficPattern = value.toString()
            "mtu" -> mtu = value.toString().toIntOrNull() ?: 0
        }
    }
}
