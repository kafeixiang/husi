package fr.husi.ui.profile

import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.AnnotatedString
import fr.husi.compose.IconMaskColors
import fr.husi.compose.IconMaskShapes
import fr.husi.compose.ListPreference
import fr.husi.compose.MaskedIcon
import fr.husi.compose.MultilineTextField
import fr.husi.compose.PasswordPreference
import fr.husi.compose.PreferenceCategory
import fr.husi.compose.PreferenceType
import fr.husi.compose.TextFieldPreference
import fr.husi.compose.UIntegerTextField
import fr.husi.compose.material3.Text
import fr.husi.compose.preferenceGroup
import fr.husi.fmt.mieru.MieruBean
import fr.husi.ktx.contentOrUnset
import fr.husi.ktx.intListN
import fr.husi.resources.Res
import fr.husi.resources.compare_arrows
import fr.husi.resources.directions_boat
import fr.husi.resources.emoji_symbols
import fr.husi.resources.handshake_mode
import fr.husi.resources.high
import fr.husi.resources.low
import fr.husi.resources.middle
import fr.husi.resources.mtu
import fr.husi.resources.mux_preference
import fr.husi.resources.not_set
import fr.husi.resources.off
import fr.husi.resources.outbound_default
import fr.husi.resources.pattern
import fr.husi.resources.person
import fr.husi.resources.profile_config
import fr.husi.resources.profile_name
import fr.husi.resources.protocol
import fr.husi.resources.proxy_cat
import fr.husi.resources.public_icon
import fr.husi.resources.router
import fr.husi.resources.server_address
import fr.husi.resources.server_port
import fr.husi.resources.traffic_pattern
import fr.husi.resources.username
import fr.husi.resources.vpn_key
import fr.husi.ui.NavRoutes
import me.zhanghai.compose.preference.ListPreferenceType
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.stringResource

private val MIERU_PROTOCOLS = listOf(MieruBean.PROTOCOL_TCP, MieruBean.PROTOCOL_UDP)
private val MIERU_MUX_LEVELS = listOf(
    MieruBean.MUX_OFF,
    MieruBean.MUX_DEFAULT,
    MieruBean.MUX_LOW,
    MieruBean.MUX_MIDDLE,
    MieruBean.MUX_HIGH,
)
private val MIERU_HANDSHAKE_MODES = intListN(3)

private fun mieruMuxSummary(level: Int): StringResource = when (level) {
    MieruBean.MUX_DEFAULT -> Res.string.outbound_default
    MieruBean.MUX_LOW -> Res.string.low
    MieruBean.MUX_MIDDLE -> Res.string.middle
    MieruBean.MUX_HIGH -> Res.string.high
    MieruBean.MUX_OFF -> Res.string.off
    else -> Res.string.not_set
}

private fun mieruHandshakeSummary(mode: Int): String = when (mode) {
    MieruBean.HANDSHAKE_DEFAULT -> "DEFAULT"
    MieruBean.HANDSHAKE_STANDARD -> "STANDARD (1-RTT)"
    MieruBean.HANDSHAKE_NO_WAIT -> "NO_WAIT (0-RTT)"
    else -> "UNKNOWN"
}

@Composable
fun MieruSettingsScreen(
    profileId: Long,
    isSubscription: Boolean,
    onResult: (updated: Boolean) -> Unit,
    onOpenConfigEditor: (NavRoutes.ConfigEditor) -> Unit,
) {
    val viewModel: MieruSettingsViewModel = profileEditorViewModel(
        profileId = profileId,
        isSubscription = isSubscription,
    ) {
        MieruSettingsViewModel()
    }

    ProfileSettingsScreenScaffold<MieruBean>(
        title = Res.string.profile_config,
        viewModel = viewModel,
        onResult = onResult,
        onOpenConfigEditor = onOpenConfigEditor,
    ) { uiState, _ ->
        mieruSettings(uiState as MieruUiState, viewModel)
    }
}

private fun LazyListScope.mieruSettings(
    uiState: MieruUiState,
    viewModel: MieruSettingsViewModel,
) {
    preferenceGroup {
        item("name", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.name,
                onValueChange = { viewModel.setName(it) },
                title = { Text(stringResource(Res.string.profile_name)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(
                        Res.drawable.emoji_symbols,
                        color = IconMaskColors.IconCyan,
                    )
                },
                summary = { Text(contentOrUnset(uiState.name)) },
                valueToText = { it },
            )
        }
    }

    item("category_proxy", PreferenceType.CATEGORY) {
        PreferenceCategory(text = { Text(stringResource(Res.string.proxy_cat)) })
    }
    preferenceGroup {
        item("server_address", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.address,
                onValueChange = { viewModel.setAddress(it) },
                title = { Text(stringResource(Res.string.server_address)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(
                        Res.drawable.router,
                        color = IconMaskColors.IconLightBlue,
                    )
                },
                summary = { Text(contentOrUnset(uiState.address)) },
                valueToText = { it },
            )
        }
        item("server_port", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.ports,
                onValueChange = { viewModel.setPorts(it) },
                title = { Text(stringResource(Res.string.server_port)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(
                        Res.drawable.directions_boat,
                        color = IconMaskColors.IconLightOrange,
                    )
                },
                summary = { Text(contentOrUnset(uiState.ports)) },
                valueToText = { it },
            )
        }
        item("protocol", PreferenceType.LIST) {
            ListPreference(
                value = uiState.protocol,
                values = MIERU_PROTOCOLS,
                onValueChange = { viewModel.setProtocol(it) },
                title = { Text(stringResource(Res.string.protocol)) },
                icon = {
                    MaskedIcon(
                        Res.drawable.compare_arrows,
                        color = IconMaskColors.IconLavender,
                    )
                },
                summary = { Text(contentOrUnset(uiState.protocol.uppercase())) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(it) },
            )
        }
        item("username", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.username,
                onValueChange = { viewModel.setUsername(it) },
                title = { Text(stringResource(Res.string.username)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.person, color = IconMaskColors.IconCyan)
                },
                summary = { Text(contentOrUnset(uiState.username)) },
                valueToText = { it },
            )
        }
        item("password", PreferenceType.TEXT_FIELD) {
            PasswordPreference(
                value = uiState.password,
                onValueChange = { viewModel.setPassword(it) },
                icon = {
                    MaskedIcon(
                        Res.drawable.vpn_key,
                        color = IconMaskColors.IconWarmGray,
                    )
                },
            )
        }
        if (uiState.protocol == MieruBean.PROTOCOL_UDP) {
            item("mtu", PreferenceType.TEXT_FIELD) {
                TextFieldPreference(
                    value = uiState.mtu,
                    onValueChange = { viewModel.setMtu(it) },
                    title = { Text(stringResource(Res.string.mtu)) },
                    textToValue = { it.toIntOrNull() ?: MieruBean.DEFAULT_MTU },
                    icon = {
                        MaskedIcon(
                            resource = Res.drawable.public_icon,
                            color = IconMaskColors.IconLightGreen,
                            shape = IconMaskShapes.route(),
                        )
                    },
                    summary = { Text(contentOrUnset(uiState.mtu)) },
                    valueToText = { it.toString() },
                    textField = { state, onOk ->
                        UIntegerTextField(state, onOk)
                    },
                )
            }
        }
        item("mux_preference", PreferenceType.LIST) {
            ListPreference(
                value = uiState.muxNumber,
                values = MIERU_MUX_LEVELS,
                onValueChange = { viewModel.setMuxNumber(it) },
                title = { Text(stringResource(Res.string.mux_preference)) },
                icon = {
                    MaskedIcon(
                        Res.drawable.compare_arrows,
                        color = IconMaskColors.IconLightYellow,
                        shape = IconMaskShapes.route(),
                    )
                },
                summary = { Text(stringResource(mieruMuxSummary(uiState.muxNumber))) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(stringResource(mieruMuxSummary(it))) },
            )
        }
        item("handshake_mode", PreferenceType.LIST) {
            ListPreference(
                value = uiState.handshakeMode,
                values = MIERU_HANDSHAKE_MODES,
                onValueChange = { viewModel.setHandshakeMode(it) },
                title = { Text(stringResource(Res.string.handshake_mode)) },
                icon = {
                    MaskedIcon(
                        Res.drawable.compare_arrows,
                        color = IconMaskColors.IconWarmGray,
                    )
                },
                summary = { Text(mieruHandshakeSummary(uiState.handshakeMode)) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(mieruHandshakeSummary(it)) },
            )
        }
        item("traffic_pattern", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.trafficPattern,
                onValueChange = viewModel::setTrafficPattern,
                title = { Text(stringResource(Res.string.traffic_pattern)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.pattern, color = IconMaskColors.IconCoral)
                },
                summary = { Text(contentOrUnset(uiState.trafficPattern)) },
                valueToText = { it },
                textField = { state, onOk ->
                    MultilineTextField(state, onOk)
                },
            )
        }
    }
}
