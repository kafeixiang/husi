package fr.husi.fmt.mieru

import kotlinx.serialization.Serializable as KxsSerializable
import fr.husi.fmt.AbstractBean
import fr.husi.fmt.BeanConverters
import fr.husi.fmt.ValidateResult
import fr.husi.io.BinaryInput
import fr.husi.io.BinaryOutput
import fr.husi.platform.PlatformInfo
import fr.husi.resources.Res
import fr.husi.resources.warn_mieru_udp

@KxsSerializable
class MieruBean : AbstractBean() {

    override val defaultPort get() = 443

    companion object {
        const val PROTOCOL_TCP = "TCP"
        const val PROTOCOL_UDP = "UDP"

        @JvmField
        val CREATOR = object : CREATOR<MieruBean>() {
            override fun newInstance(): MieruBean {
                return MieruBean()
            }

            override fun newArray(size: Int): Array<MieruBean?> {
                return arrayOfNulls(size)
            }
        }
    }

    var protocol: String = PROTOCOL_TCP
    var username: String = ""
    var password: String = ""
    var serverPorts: String = ""
    var mtu: Int = 1400
    var trafficPattern: String = ""
    var handshakeMode: Int = 1 // 0: DEFAULT, 1: STANDARD, 2: NO_WAIT

    override val canSelfProtect get() = PlatformInfo.isAndroid

    override fun initializeDefaultValues() {
        super.initializeDefaultValues()
        if (protocol.isEmpty()) protocol = PROTOCOL_TCP
        // Mieru multiplexing level is 0-4 (0=DEFAULT, 1=LOW, 2=MIDDLE, 3=HIGH, 4=OFF)
        if (serverMuxNumber !in 0..4) serverMuxNumber = 0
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
        if (version == 1) {
            if (protocol == PROTOCOL_UDP) {
                mtu = input.readInt()
            }
        } else if (version >= 2) {
            if (protocol == PROTOCOL_UDP) {
                mtu = input.readInt()
            }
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
        if (mtu != 1400 && other.mtu == 1400) other.mtu = mtu
        if (trafficPattern.isNotBlank() && other.trafficPattern.isBlank()) other.trafficPattern = trafficPattern
        if (handshakeMode != 1 && other.handshakeMode == 1) other.handshakeMode = handshakeMode
        if (serverMuxNumber != 0 && other.serverMuxNumber == 0) other.serverMuxNumber = serverMuxNumber
    }

    override fun displayAddress(): String {
        return if (serverPorts.isNotBlank()) {
            fr.husi.ktx.joinAddress(serverAddress, serverPorts)
        } else {
            super.displayAddress()
        }
    }

    override val canTCPing get() = protocol == PROTOCOL_TCP

    override fun clone(): MieruBean {
        return BeanConverters.deserialize(MieruBean(), BeanConverters.serialize(this))
    }
}
