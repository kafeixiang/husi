package fr.husi.fmt.mieru

import fr.husi.fmt.FmtTestConstant
import fr.husi.fmt.clash.parseClashProxy
import fr.husi.ktx.toJsonMapKxs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull

class MieruFmtTest {

    private fun Any?.asJsonMap(): Map<String, Any?> = assertIs(this)

    private fun Any?.asJsonList(): List<Any?> = assertIs(this)

    private fun Map<String, Any?>.firstProfile(): Map<String, Any?> =
        this["profiles"].asJsonList().first().asJsonMap()

    private fun mieruUriOf(serverMuxNumber: Int): String = MieruBean().apply {
        serverAddress = "example.com"
        serverPort = 8080
        username = "user"
        password = "pass"
        this.serverMuxNumber = serverMuxNumber
    }.toUri()

    private fun mieruProfileOf(serverMuxNumber: Int): Map<String, Any?> = MieruBean().apply {
        serverAddress = "example.com"
        serverPort = 8080
        username = "user"
        password = "secret"
        protocol = MieruBean.PROTOCOL_TCP
        this.serverMuxNumber = serverMuxNumber
    }.also { it.initializeDefaultValues() }
        .buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs().firstProfile()

    @Test
    fun `single port links preserve UDP and accept legacy TCP`() {
        val legacy = parseMieru(FmtTestConstant.MIERU_URL)
        assertEquals(MieruBean.PROTOCOL_TCP, legacy.protocol)
        val udp = parseMieru("mierus://user:pass@example.com?port=9000&protocol=udp")
        assertEquals(9000, udp.serverPort)
        assertEquals("UDP", udp.protocol)
        val link = udp.toUri()
        assertEquals(true, link.contains("port=9000&protocol=UDP"))
        assertEquals("UDP", parseMieru(link).protocol)
    }

    @Test
    fun `ambiguous or invalid bindings cannot silently become TCP`() {
        for (binding in listOf(
            "?port=1&port=2", "?port=0", "?port=65536", "?port=20-10",
            ":123?port=456", "?protocol=TCP&protocol=UDP", "?protocol=other",
        )) {
            assertFailsWith<IllegalArgumentException>(binding) {
                parseMieru("mierus://user:pass@example.com$binding")
            }
        }
        val ranged = parseMieru("mierus://user:pass@example.com?port=1-2&protocol=UDP")
        assertEquals("1-2", ranged.serverPorts)
        assertEquals("UDP", ranged.protocol)
    }

    @Test
    fun `parseMieru should parse url with all fields`() {
        val bean = parseMieru(FmtTestConstant.MIERU_URL)

        assertEquals("example.com", bean.serverAddress)
        assertEquals(8080, bean.serverPort)
        assertEquals("user", bean.username)
        assertEquals("pass", bean.password)
        assertEquals("myprofile", bean.name)
        assertEquals(1400, bean.mtu)
        assertEquals(3, bean.serverMuxNumber)
    }

    @Test
    fun `parseMieru should use defaults for missing or unknown optional fields`() {
        val bean = parseMieru("mierus://user:pass@example.com?multiplexing=UNKNOWN")

        assertEquals(443, bean.serverPort)
        assertEquals(0, bean.mtu)
        assertEquals(0, bean.serverMuxNumber)
    }

    @Test
    fun `parseMieru should preserve base64 traffic pattern from share link`() {
        val bean = parseMieru(FmtTestConstant.MIERU_TRAFFIC_PATTERN_URL)

        assertEquals(FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64, bean.trafficPattern)
    }

    @Test
    fun `parseMieru should read the mieru enum names of all multiplexing levels`() {
        fun levelOf(link: String): Int = parseMieru(link).serverMuxNumber

        assertEquals(4, levelOf("mierus://user:pass@example.com?multiplexing=MULTIPLEXING_OFF"))
        assertEquals(0, levelOf("mierus://user:pass@example.com?multiplexing=MULTIPLEXING_DEFAULT"))
        assertEquals(1, levelOf("mierus://user:pass@example.com?multiplexing=MULTIPLEXING_LOW"))
        assertEquals(2, levelOf("mierus://user:pass@example.com?multiplexing=MULTIPLEXING_MIDDLE"))
        assertEquals(3, levelOf("mierus://user:pass@example.com?multiplexing=MULTIPLEXING_HIGH"))
    }

    @Test
    fun `toUri should preserve serializable fields through parseMieru`() {
        val source = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "pass"
            name = "myprofile"
            mtu = 1200
            serverMuxNumber = 2
        }

        val parsed = parseMieru(source.toUri())

        assertEquals(source.serverAddress, parsed.serverAddress)
        assertEquals(source.serverPort, parsed.serverPort)
        assertEquals(source.username, parsed.username)
        assertEquals(source.password, parsed.password)
        assertEquals(source.name, parsed.name)
        assertEquals(source.mtu, parsed.mtu)
        assertEquals(source.serverMuxNumber, parsed.serverMuxNumber)
    }

    @Test
    fun `toUri should omit empty optional query fields`() {
        val source = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "pass"
            mtu = 0
            serverMuxNumber = 0
        }

        val uri = source.toUri()
        val parsed = parseMieru(uri)

        assertFalse(uri.contains("profile="))
        assertFalse(uri.contains("mtu="))
        assertFalse(uri.contains("multiplexing="))
        assertEquals(0, parsed.mtu)
        assertEquals(0, parsed.serverMuxNumber)
    }

    @Test
    fun `toUri should export every multiplexing level with the mieru enum name`() {
        assertEquals(true, mieruUriOf(1).contains("multiplexing=MULTIPLEXING_LOW"))
        assertEquals(true, mieruUriOf(2).contains("multiplexing=MULTIPLEXING_MIDDLE"))
        assertEquals(true, mieruUriOf(3).contains("multiplexing=MULTIPLEXING_HIGH"))
        assertEquals(true, mieruUriOf(4).contains("multiplexing=MULTIPLEXING_OFF"))
    }

    @Test
    fun `buildMieruConfig should map key fields to structured json`() {
        val bean = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "secret"
            protocol = MieruBean.PROTOCOL_TCP
            mtu = 1400
            serverMuxNumber = 3
            handshakeMode = 1
        }
        bean.initializeDefaultValues()

        val config = bean.buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs()

        assertEquals("default", config["activeProfile"])
        assertEquals(2080, assertIs<Number>(config["socks5Port"]).toInt())
        assertNull(config["loggingLevel"])

        val profiles = config["profiles"].asJsonList()
        assertEquals(1, profiles.size)
        val profile = profiles.first().asJsonMap()
        assertEquals("default", profile["profileName"])
        assertEquals(1400, assertIs<Number>(profile["mtu"]).toInt())
        assertEquals("HANDSHAKE_STANDARD", profile["handshakeMode"])

        val user = profile["user"].asJsonMap()
        assertEquals("user", user["name"])
        assertEquals("secret", user["password"])

        val servers = profile["servers"].asJsonList()
        val firstServer = servers.first().asJsonMap()
        assertEquals("example.com", firstServer["domainName"])
        assertNull(firstServer["ipAddress"])

        val bindings = firstServer["portBindings"].asJsonList()
        val firstBinding = bindings.first().asJsonMap()
        assertEquals(8080, assertIs<Number>(firstBinding["port"]).toInt())
        assertEquals("TCP", firstBinding["protocol"])

        val multiplexing = profile["multiplexing"].asJsonMap()
        assertEquals("MULTIPLEXING_HIGH", multiplexing["level"])
    }

    @Test
    fun `buildMieruConfig should write the mieru enum name of every multiplexing level`() {
        fun levelOf(serverMuxNumber: Int): Any? =
            mieruProfileOf(serverMuxNumber)["multiplexing"].asJsonMap()["level"]

        assertEquals("MULTIPLEXING_LOW", levelOf(1))
        assertEquals("MULTIPLEXING_MIDDLE", levelOf(2))
        assertEquals("MULTIPLEXING_HIGH", levelOf(3))
        assertEquals("MULTIPLEXING_OFF", levelOf(4))
        assertNull(mieruProfileOf(0)["multiplexing"])
    }

    @Test
    fun `buildMieruConfig should put IP server address into ipAddress`() {
        val bean = MieruBean().apply {
            serverAddress = "12.34.56.78"
            serverPort = 8080
            username = "user"
            password = "secret"
            protocol = MieruBean.PROTOCOL_TCP
        }
        bean.initializeDefaultValues()

        val config = bean.buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs()
        val firstServer = config.firstProfile()["servers"].asJsonList().first().asJsonMap()

        assertEquals("12.34.56.78", firstServer["ipAddress"])
        assertNull(firstServer["domainName"])
    }

    @Test
    fun `buildMieruConfig should set trafficPattern field directly`() {
        val bean = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "secret"
            protocol = MieruBean.PROTOCOL_TCP
            trafficPattern = """
                {
                  "activeProfile": "should-not-override",
                  "trafficPattern": {
                    "unlockAll": false,
                    "tcpFragment": {
                      "enable": true,
                      "maxSleepMs": 10
                    },
                    "nonce": {
                      "type": "NONCE_TYPE_PRINTABLE",
                      "applyToAllUDPPacket": true,
                      "minLen": 6,
                      "maxLen": 8
                    }
                  }
                }
            """.trimIndent()
        }
        bean.initializeDefaultValues()

        val config = bean.buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs()
        val trafficPattern = config.firstProfile()["trafficPattern"].asJsonMap()

        assertEquals("default", config["activeProfile"])
        assertEquals(false, trafficPattern["unlockAll"])

        val tcpFragment = trafficPattern["tcpFragment"].asJsonMap()
        assertEquals(true, tcpFragment["enable"])
        assertEquals(10, assertIs<Number>(tcpFragment["maxSleepMs"]).toInt())

        val nonce = trafficPattern["nonce"].asJsonMap()
        assertEquals("NONCE_TYPE_PRINTABLE", nonce["type"])
        assertEquals(true, nonce["applyToAllUDPPacket"])
        assertEquals(6, assertIs<Number>(nonce["minLen"]).toInt())
        assertEquals(8, assertIs<Number>(nonce["maxLen"]).toInt())
    }

    @Test
    fun `buildMieruConfig should accept base64 trafficPattern input`() {
        val bean = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "secret"
            protocol = MieruBean.PROTOCOL_TCP
            trafficPattern = FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64
        }
        bean.initializeDefaultValues()

        val config = bean.buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs()
        val trafficPattern = config.firstProfile()["trafficPattern"].asJsonMap()

        assertEquals(42, assertIs<Number>(trafficPattern["seed"]).toInt())
        assertEquals(true, trafficPattern["unlockAll"])
        val nonce = trafficPattern["nonce"].asJsonMap()
        assertEquals("NONCE_TYPE_FIXED", nonce["type"])
    }

    @Test
    fun `toUri should export trafficPattern as base64 protobuf`() {
        val source = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 8080
            username = "user"
            password = "pass"
            trafficPattern = """
                {
                  "trafficPattern": {
                    "seed": 42,
                    "unlockAll": true,
                    "tcpFragment": {
                      "enable": true,
                      "maxSleepMs": 10
                    },
                    "nonce": {
                      "type": "NONCE_TYPE_FIXED",
                      "applyToAllUDPPacket": true,
                      "customHexStrings": [
                        "00010203",
                        "04050607"
                      ]
                    }
                  }
                }
            """.trimIndent()
        }

        val uri = source.toUri()
        val parsed = parseMieru(uri)

        assertEquals(
            true,
            uri.contains("traffic-pattern=${FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64}"),
        )
        assertEquals(FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64, parsed.trafficPattern)
    }

    @Test
    fun `buildMieruConfig should decode base64 trafficPattern from share link`() {
        val bean = parseMieru(FmtTestConstant.MIERU_TRAFFIC_PATTERN_CONFIG_URL)
        bean.protocol = MieruBean.PROTOCOL_TCP
        bean.initializeDefaultValues()

        val config = bean.buildMieruConfig(port = 2080, logLevel = 0).toJsonMapKxs()
        val trafficPattern = config.firstProfile()["trafficPattern"].asJsonMap()

        assertEquals(42, assertIs<Number>(trafficPattern["seed"]).toInt())
        assertEquals(true, trafficPattern["unlockAll"])
    }

    @Test
    fun `applyFeatureSettings should copy features to target without overwriting credentials`() {
        val template = MieruBean().apply {
            username = "template_user"
            password = "template_pass"
            serverPorts = "1000-2000"
            protocol = MieruBean.PROTOCOL_UDP
            mtu = 1350
            trafficPattern = "custom-pattern"
            handshakeMode = 2
            serverMuxNumber = 3
        }
        val target = MieruBean().apply {
            username = "original_user"
            password = "original_pass"
            serverPorts = "8080"
            protocol = MieruBean.PROTOCOL_TCP
            mtu = 1400
            trafficPattern = ""
            handshakeMode = 1
            serverMuxNumber = 0
        }

        template.applyFeatureSettings(target)

        assertEquals("original_user", target.username)
        assertEquals("original_pass", target.password)
        assertEquals("8080", target.serverPorts)
        assertEquals(MieruBean.PROTOCOL_TCP, target.protocol)
        assertEquals(1350, target.mtu)
        assertEquals("custom-pattern", target.trafficPattern)
        assertEquals(2, target.handshakeMode)
        assertEquals(3, target.serverMuxNumber)
    }

    @Test
    fun `displayAddress should show serverPorts when configured`() {
        val bean = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 443
            serverPorts = "2000-3000"
        }
        assertEquals("example.com:2000-3000", bean.displayAddress())

        bean.serverPorts = ""
        assertEquals("example.com:443", bean.displayAddress())
    }

    @Test
    fun `toUri should always include port in query parameter`() {
        val singlePortBean = MieruBean().apply {
            serverAddress = "example.com"
            serverPort = 443
            username = "user"
            password = "pass"
        }
        val uri = singlePortBean.toUri()
        val parsed = parseMieru(uri)

        assertEquals(true, uri.contains("port=443"))
        assertEquals(443, parsed.serverPort)

        val portRangeBean = MieruBean().apply {
            serverAddress = "example.com"
            serverPorts = "1000-2000"
            username = "user"
            password = "pass"
        }
        val rangeUri = portRangeBean.toUri()
        val rangeParsed = parseMieru(rangeUri)

        assertEquals(true, rangeUri.contains("port=1000-2000"))
        assertEquals("1000-2000", rangeParsed.serverPorts)
    }

    @Test
    fun `applyFeatureSettings should not overwrite subscription server settings`() {
        val oldBean = MieruBean().apply {
            protocol = MieruBean.PROTOCOL_TCP
            mtu = 1400
            trafficPattern = ""
            handshakeMode = 1
            serverMuxNumber = 0
        }
        val newBean = MieruBean().apply {
            protocol = MieruBean.PROTOCOL_UDP
            mtu = 1280
            trafficPattern = FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64
            handshakeMode = 2
            serverMuxNumber = 3
        }
        oldBean.applyFeatureSettings(newBean)
        assertEquals(MieruBean.PROTOCOL_UDP, newBean.protocol)
        assertEquals(1280, newBean.mtu)
        assertEquals(FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64, newBean.trafficPattern)
        assertEquals(2, newBean.handshakeMode)
        assertEquals(3, newBean.serverMuxNumber)
    }

    @Test
    fun `parseClashProxy should parse full mieru options`() {
        val clashMap = mapOf(
            "name" to "ClashMieru",
            "type" to "mieru",
            "server" to "mieru.example.com",
            "port-range" to "2012-2022",
            "transport" to "udp",
            "username" to "alice",
            "password" to "secret",
            "multiplexing" to "MULTIPLEXING_HIGH",
            "handshake-mode" to "HANDSHAKE_NO_WAIT",
            "traffic-pattern" to FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64,
            "mtu" to 1280,
        )
        val bean = assertIs<MieruBean>(parseClashProxy(clashMap))
        assertEquals("ClashMieru", bean.name)
        assertEquals("mieru.example.com", bean.serverAddress)
        assertEquals("2012-2022", bean.serverPorts)
        assertEquals(MieruBean.PROTOCOL_UDP, bean.protocol)
        assertEquals("alice", bean.username)
        assertEquals("secret", bean.password)
        assertEquals(3, bean.serverMuxNumber)
        assertEquals(2, bean.handshakeMode)
        assertEquals(FmtTestConstant.MIERU_TRAFFIC_PATTERN_BASE64, bean.trafficPattern)
        assertEquals(1280, bean.mtu)
    }
}
