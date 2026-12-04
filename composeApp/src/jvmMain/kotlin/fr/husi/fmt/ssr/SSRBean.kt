package fr.husi.fmt.ssr

import kotlinx.serialization.Serializable as KxsSerializable
import fr.husi.fmt.AbstractBean
import fr.husi.fmt.BeanConverters
import fr.husi.fmt.ValidateResult
import fr.husi.io.BinaryInput
import fr.husi.io.BinaryOutput
import fr.husi.resources.Res
import fr.husi.resources.warn_insecure

@KxsSerializable
class SSRBean : AbstractBean() {

    companion object {
        @JvmField
        val CREATOR = object : CREATOR<SSRBean>() {
            override fun newInstance(): SSRBean {
                return SSRBean()
            }

            override fun newArray(size: Int): Array<SSRBean?> {
                return arrayOfNulls(size)
            }
        }
    }

    var method: String = "aes-256-cfb"
    var password: String = ""
    var protocol: String = "origin"
    var protocolParam: String = ""
    var obfs: String = "plain"
    var obfsParam: String = ""
    var udp: Boolean = true

    override fun network(): String = if (udp) "tcp,udp" else "tcp"

    override fun initializeDefaultValues() {
        super.initializeDefaultValues()
        if (method.isBlank()) method = "aes-256-cfb"
        if (protocol.isBlank()) protocol = "origin"
        if (obfs.isBlank()) obfs = "plain"
    }

    override fun isInsecure(): ValidateResult {
        val result = super.isInsecure()
        if (shouldReturnFromInsecureCheck(result)) return result
        val normalized = method.lowercase().removeSuffix("_compatible")
        if (normalized in setOf("none", "plain", "dummy", "table")) {
            return ValidateResult.Insecure(Res.string.warn_insecure)
        }
        return ValidateResult.Secure.Continue
    }

    override fun serialize(output: BinaryOutput) {
        output.writeInt(2)
        super.serialize(output)
        output.writeString(method)
        output.writeString(password)
        output.writeString(protocol)
        output.writeString(protocolParam)
        output.writeString(obfs)
        output.writeString(obfsParam)
        output.writeBoolean(udp)
    }

    override fun deserialize(input: BinaryInput) {
        val version = input.readInt()
        super.deserialize(input)
        method = input.readString()
        password = input.readString()
        protocol = input.readString()
        protocolParam = input.readString()
        obfs = input.readString()
        obfsParam = input.readString()
        if (version >= 2) {
            udp = input.readBoolean()
        }
    }

    override fun applyFeatureSettings(other: AbstractBean) {
        if (other !is SSRBean) return
        other.udp = udp
    }

    override fun clone(): SSRBean {
        return BeanConverters.ssrDeserialize(BeanConverters.serialize(this))!!
    }

    override val defaultPort get() = 8388
}
