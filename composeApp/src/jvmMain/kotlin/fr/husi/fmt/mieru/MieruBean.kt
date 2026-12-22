package fr.husi.fmt.mieru

import fr.husi.fmt.AbstractBean
import fr.husi.fmt.BeanConverters
import fr.husi.fmt.ValidateResult
import fr.husi.fmt.copyFeatureIfBlank
import fr.husi.fmt.copyFeatureIfDefault
import fr.husi.io.BinaryInput
import fr.husi.io.BinaryOutput
import fr.husi.ktx.joinAddress
import fr.husi.platform.PlatformInfo
import fr.husi.resources.Res
import fr.husi.resources.warn_mieru_udp
import kotlinx.serialization.Serializable as KxsSerializable

@KxsSerializable
class MieruBean : AbstractBean() {

    override val defaultPort get() = 443

    companion object {
        const val PROTOCOL_TCP = "TCP"
        const val PROTOCOL_UDP = "UDP"

        const val DEFAULT_MTU = 1400

        const val MUX_DEFAULT = 0
        const val MUX_LOW = 1
        const val MUX_MIDDLE = 2
        const val MUX_HIGH = 3
        const val MUX_OFF = 4

        const val HANDSHAKE_DEFAULT = 0
        const val HANDSHAKE_STANDARD = 1
        const val HANDSHAKE_NO_WAIT = 2

        @JvmField
        val CREATOR = object : CREATOR<MieruBean>() {
            override fun newInstance(): MieruBean = MieruBean()
            override fun newArray(size: Int): Array<MieruBean?> = arrayOfNulls(size)
        }
    }

    var protocol: String = PROTOCOL_TCP
    var username: String = ""
    var password: String = ""
    var serverPorts: String = ""
    var mtu: Int = DEFAULT_MTU
    var trafficPattern: String = ""
    var handshakeMode: Int = HANDSHAKE_STANDARD

    override val canSelfProtect get() = PlatformInfo.isAndroid

    override fun initializeDefaultValues() {
        super.initializeDefaultValues()
        if (protocol.isEmpty()) protocol = PROTOCOL_TCP
        if (serverMuxNumber !in MUX_DEFAULT..MUX_OFF) serverMuxNumber = MUX_DEFAULT
    }

    override fun isInsecure(): ValidateResult {
        val result = super.isInsecure()
        if (shouldReturnFromInsecureCheck(result)) return result

        if (protocol.equals(PROTOCOL_UDP, ignoreCase = true)) {
            return ValidateResult.Insecure(Res.string.warn_mieru_udp)
        }
        return ValidateResult.Secure.Continue
    }

    override fun serialize(output: BinaryOutput) {
        output.writeInt(6) // Version 6: Removed heartbeatInterval, heartbeatJitter, userHint
        super.serialize(output)
        output.writeString(protocol)
        output.writeString(username)
        output.writeString(password)
        if (protocol == PROTOCOL_UDP) {
            output.writeInt(mtu)
        }
        output.writeString(trafficPattern)
        output.writeInt(handshakeMode)
        output.writeString(serverPorts)
    }

    override fun deserialize(input: BinaryInput) {
        val version = input.readInt()
        super.deserialize(input)
        protocol = input.readString().uppercase()
        username = input.readString()
        password = input.readString()
        if (version >= 1 && protocol == PROTOCOL_UDP) {
            mtu = input.readInt()
        }
        if (version >= 2) {
            trafficPattern = input.readString()
        }
        if (version >= 3) {
            handshakeMode = input.readInt()
        }
        if (version in 4..5) {
            val _ = input.readInt() // heartbeatInterval
            val _ = Double.fromBits(input.readLong()) // heartbeatJitter
            val _ = input.readString() // userHint
        }
        if (version >= 5) {
            serverPorts = input.readString()
        }
    }

    override fun applyFeatureSettings(other: AbstractBean) {
        if (other !is MieruBean) return
        copyFeatureIfDefault(other, MieruBean::mtu, DEFAULT_MTU)
        copyFeatureIfBlank(other, MieruBean::trafficPattern)
        copyFeatureIfDefault(other, MieruBean::handshakeMode, HANDSHAKE_STANDARD)
        copyFeatureIfDefault(other, MieruBean::serverMuxNumber, MUX_DEFAULT)
    }

    override fun displayAddress(): String {
        return if (serverPorts.isNotBlank()) {
            joinAddress(serverAddress, serverPorts)
        } else {
            super.displayAddress()
        }
    }

    override val canTCPing get() = protocol == PROTOCOL_TCP

    override fun clone(): MieruBean {
        return BeanConverters.deserialize(MieruBean(), BeanConverters.serialize(this))
    }
}
