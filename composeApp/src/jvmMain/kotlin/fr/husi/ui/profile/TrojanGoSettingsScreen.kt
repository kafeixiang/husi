package fr.husi.ui.profile

import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.AnnotatedString
import fr.husi.compose.IconMaskColors
import fr.husi.compose.ListPreference
import fr.husi.compose.MaskedIcon
import fr.husi.compose.PasswordPreference
import fr.husi.compose.PreferenceCategory
import fr.husi.compose.PreferenceType
import fr.husi.compose.SwitchPreference
import fr.husi.compose.TextFieldPreference
import fr.husi.compose.UIntegerTextField
import fr.husi.compose.material3.Text
import fr.husi.compose.preferenceGroup
import fr.husi.fmt.trojan_go.TROJAN_GO_SS_METHODS
import fr.husi.fmt.trojan_go.TrojanGoBean
import fr.husi.ktx.contentOrUnset
import fr.husi.resources.Res
import fr.husi.resources.action_shadowsocks
import fr.husi.resources.allow_insecure
import fr.husi.resources.allow_insecure_sum
import fr.husi.resources.alpn
import fr.husi.resources.compare_arrows
import fr.husi.resources.copyright
import fr.husi.resources.directions_boat
import fr.husi.resources.emoji_symbols
import fr.husi.resources.enable_mux
import fr.husi.resources.enc_method
import fr.husi.resources.encryption
import fr.husi.resources.enhanced_encryption
import fr.husi.resources.format_align_left
import fr.husi.resources.layers
import fr.husi.resources.low_priority
import fr.husi.resources.mux_number
import fr.husi.resources.mux_preference
import fr.husi.resources.mux_sum
import fr.husi.resources.network
import fr.husi.resources.plugin
import fr.husi.resources.profile_config
import fr.husi.resources.profile_name
import fr.husi.resources.proxy_cat
import fr.husi.resources.router
import fr.husi.resources.security
import fr.husi.resources.server_address
import fr.husi.resources.server_port
import fr.husi.resources.sni
import fr.husi.resources.tcp_fast_open
import fr.husi.resources.toc
import fr.husi.resources.trojan_go_plugin_unsupported
import fr.husi.resources.udp
import fr.husi.resources.utls_fingerprint
import fr.husi.resources.ws_host
import fr.husi.resources.ws_path
import fr.husi.ui.NavRoutes
import me.zhanghai.compose.preference.ListPreferenceType
import org.jetbrains.compose.resources.stringResource

private val TROJAN_GO_TRANSPORT_TYPES = listOf("original", "ws")
private val TROJAN_GO_ENCRYPTION_TYPES = listOf("none", "ss")

private fun trojanGoTransportLabel(type: String): String = when (type) {
    "ws" -> "WebSocket (ws)"
    else -> "Original (TCP)"
}

private fun trojanGoEncryptionLabel(encryption: String): String = when (encryption) {
    "ss" -> "Shadowsocks"
    else -> "None"
}

@Composable
fun TrojanGoSettingsScreen(
    profileId: Long,
    isSubscription: Boolean,
    onOpenConfigEditor: (NavRoutes.ConfigEditor) -> Unit,
    onResult: (updated: Boolean) -> Unit,
) {
    val viewModel: TrojanGoSettingsViewModel = profileEditorViewModel(
        profileId = profileId,
        isSubscription = isSubscription,
    ) {
        TrojanGoSettingsViewModel()
    }

    ProfileSettingsScreenScaffold<TrojanGoBean>(
        title = Res.string.profile_config,
        viewModel = viewModel,
        onResult = onResult,
        onOpenConfigEditor = onOpenConfigEditor,
    ) { uiState, _ ->
        trojanGoSettings(uiState as TrojanGoUiState, viewModel)
    }
}

private fun LazyListScope.trojanGoSettings(
    uiState: TrojanGoUiState,
    viewModel: TrojanGoSettingsViewModel,
) {
    trojanGoBasicSection(uiState, viewModel)
    trojanGoTransportSection(uiState, viewModel)
    trojanGoShadowsocksSection(uiState, viewModel)
    trojanGoMuxSection(uiState, viewModel)
}

private fun LazyListScope.trojanGoBasicSection(
    uiState: TrojanGoUiState,
    viewModel: TrojanGoSettingsViewModel,
) {
    preferenceGroup {
        item("name", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.name,
                onValueChange = { viewModel.setName(it) },
                title = { Text(stringResource(Res.string.profile_name)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.emoji_symbols, color = IconMaskColors.IconCyan)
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
                    MaskedIcon(Res.drawable.router, color = IconMaskColors.IconCyan)
                },
                summary = { Text(contentOrUnset(uiState.address)) },
                valueToText = { it },
            )
        }
        item("server_port", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.port,
                onValueChange = { viewModel.setPort(it) },
                title = { Text(stringResource(Res.string.server_port)) },
                textToValue = { it.toIntOrNull() ?: 443 },
                icon = {
                    MaskedIcon(Res.drawable.directions_boat, color = IconMaskColors.IconCyan)
                },
                summary = { Text(uiState.port.toString()) },
                valueToText = { it.toString() },
                textField = { state, onOk ->
                    UIntegerTextField(state, onOk, minValue = 1, maxValue = 65535)
                },
            )
        }
        item("password", PreferenceType.TEXT_FIELD) {
            PasswordPreference(
                value = uiState.password,
                onValueChange = { viewModel.setPassword(it) },
            )
        }
        item("sni", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.sni,
                onValueChange = { viewModel.setSni(it) },
                title = { Text(stringResource(Res.string.sni)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.copyright, color = IconMaskColors.IconLightGreen)
                },
                summary = { Text(contentOrUnset(uiState.sni)) },
                valueToText = { it },
            )
        }
        item("fingerprint", PreferenceType.LIST) {
            ListPreference(
                value = uiState.fingerprint,
                values = fingerprints,
                onValueChange = { viewModel.setFingerprint(it) },
                title = { Text(stringResource(Res.string.utls_fingerprint)) },
                icon = {
                    MaskedIcon(Res.drawable.security, color = IconMaskColors.IconCyan)
                },
                summary = { Text(contentOrUnset(uiState.fingerprint)) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(it) },
            )
        }
        item("alpn", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.alpn,
                onValueChange = { viewModel.setAlpn(it) },
                title = { Text(stringResource(Res.string.alpn)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.toc, color = IconMaskColors.IconLightBlue)
                },
                summary = { Text(contentOrUnset(uiState.alpn)) },
                valueToText = { it },
            )
        }
        item("allow_insecure", PreferenceType.SWITCH) {
            SwitchPreference(
                value = uiState.allowInsecure,
                onValueChange = { viewModel.setAllowInsecure(it) },
                title = { Text(stringResource(Res.string.allow_insecure)) },
                summary = { Text(stringResource(Res.string.allow_insecure_sum)) },
                icon = {
                    MaskedIcon(Res.drawable.enhanced_encryption, color = IconMaskColors.IconCoral)
                },
            )
        }
        item("udp", PreferenceType.SWITCH) {
            SwitchPreference(
                value = uiState.udp,
                onValueChange = { viewModel.setUdp(it) },
                title = { Text(stringResource(Res.string.udp)) },
                icon = {
                    MaskedIcon(Res.drawable.router, color = IconMaskColors.IconCoral)
                },
            )
        }
        item("tcp_fast_open", PreferenceType.SWITCH) {
            SwitchPreference(
                value = uiState.tcpFastOpen,
                onValueChange = { viewModel.setTcpFastOpen(it) },
                title = { Text(stringResource(Res.string.tcp_fast_open)) },
                icon = {
                    MaskedIcon(Res.drawable.compare_arrows, color = IconMaskColors.IconLightGreen)
                },
            )
        }
    }
}

private fun LazyListScope.trojanGoTransportSection(
    uiState: TrojanGoUiState,
    viewModel: TrojanGoSettingsViewModel,
) {
    item("category_transport", PreferenceType.CATEGORY) {
        PreferenceCategory(text = { Text(stringResource(Res.string.network)) })
    }
    preferenceGroup {
        item("transport_type", PreferenceType.LIST) {
            ListPreference(
                value = uiState.type,
                values = TROJAN_GO_TRANSPORT_TYPES,
                onValueChange = { viewModel.setType(it) },
                title = { Text(stringResource(Res.string.network)) },
                icon = {
                    MaskedIcon(Res.drawable.compare_arrows, color = IconMaskColors.IconLightBlue)
                },
                summary = { Text(trojanGoTransportLabel(uiState.type)) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(trojanGoTransportLabel(it)) },
            )
        }
        if (uiState.type == "ws") {
            item("ws_host", PreferenceType.TEXT_FIELD) {
                TextFieldPreference(
                    value = uiState.host,
                    onValueChange = { viewModel.setHost(it) },
                    title = { Text(stringResource(Res.string.ws_host)) },
                    textToValue = { it },
                    icon = {
                        MaskedIcon(Res.drawable.router, color = IconMaskColors.IconLightBlue)
                    },
                    summary = { Text(contentOrUnset(uiState.host)) },
                    valueToText = { it },
                )
            }
            item("ws_path", PreferenceType.TEXT_FIELD) {
                TextFieldPreference(
                    value = uiState.path,
                    onValueChange = { viewModel.setPath(it) },
                    title = { Text(stringResource(Res.string.ws_path)) },
                    textToValue = { it },
                    icon = {
                        MaskedIcon(Res.drawable.format_align_left, color = IconMaskColors.IconLightBlue)
                    },
                    summary = { Text(contentOrUnset(uiState.path)) },
                    valueToText = { it },
                )
            }
        }
        item("plugin", PreferenceType.TEXT_FIELD) {
            TextFieldPreference(
                value = uiState.plugin,
                onValueChange = { viewModel.setPlugin(it) },
                title = { Text(stringResource(Res.string.plugin)) },
                textToValue = { it },
                icon = {
                    MaskedIcon(Res.drawable.router, color = IconMaskColors.IconLightBlue)
                },
                summary = {
                    val hint = stringResource(Res.string.trojan_go_plugin_unsupported)
                    Text(if (uiState.plugin.isNotBlank()) "${uiState.plugin} ($hint)" else hint)
                },
                valueToText = { it },
            )
        }
    }
}

private fun LazyListScope.trojanGoShadowsocksSection(
    uiState: TrojanGoUiState,
    viewModel: TrojanGoSettingsViewModel,
) {
    item("category_shadowsocks", PreferenceType.CATEGORY) {
        PreferenceCategory(text = { Text(stringResource(Res.string.action_shadowsocks)) })
    }
    preferenceGroup {
        item("encryption", PreferenceType.LIST) {
            ListPreference(
                value = uiState.encryption,
                values = TROJAN_GO_ENCRYPTION_TYPES,
                onValueChange = { viewModel.setEncryption(it) },
                title = { Text(stringResource(Res.string.encryption)) },
                icon = {
                    MaskedIcon(Res.drawable.layers, color = IconMaskColors.IconLavender)
                },
                summary = { Text(trojanGoEncryptionLabel(uiState.encryption)) },
                type = ListPreferenceType.DROPDOWN_MENU,
                valueToText = { AnnotatedString(trojanGoEncryptionLabel(it)) },
            )
        }
        if (uiState.encryption == "ss") {
            item("ss_method", PreferenceType.LIST) {
                ListPreference(
                    value = uiState.ssMethod,
                    values = TROJAN_GO_SS_METHODS,
                    onValueChange = { viewModel.setSSMethod(it) },
                    title = { Text(stringResource(Res.string.enc_method)) },
                    icon = {
                        MaskedIcon(Res.drawable.enhanced_encryption, color = IconMaskColors.IconLightBlue)
                    },
                    summary = { Text(contentOrUnset(uiState.ssMethod)) },
                    type = ListPreferenceType.DROPDOWN_MENU,
                    valueToText = { AnnotatedString(it) },
                )
            }
            item("ss_password", PreferenceType.TEXT_FIELD) {
                PasswordPreference(
                    value = uiState.ssPassword,
                    onValueChange = { viewModel.setSSPassword(it) },
                )
            }
        }
    }
}

private fun LazyListScope.trojanGoMuxSection(
    uiState: TrojanGoUiState,
    viewModel: TrojanGoSettingsViewModel,
) {
    item("category_mux", PreferenceType.CATEGORY) {
        PreferenceCategory(text = { Text(stringResource(Res.string.mux_preference)) })
    }
    preferenceGroup {
        item("mux", PreferenceType.SWITCH) {
            SwitchPreference(
                value = uiState.mux,
                onValueChange = { viewModel.setMux(it) },
                title = { Text(stringResource(Res.string.enable_mux)) },
                summary = { Text(stringResource(Res.string.mux_sum)) },
                icon = {
                    MaskedIcon(Res.drawable.compare_arrows, color = IconMaskColors.IconLightOrange)
                },
            )
        }
        if (uiState.mux) {
            item("mux_concurrency", PreferenceType.TEXT_FIELD) {
                TextFieldPreference(
                    value = uiState.muxConcurrency,
                    onValueChange = { viewModel.setMuxConcurrency(it) },
                    title = { Text(stringResource(Res.string.mux_number)) },
                    textToValue = { it.toIntOrNull() ?: 8 },
                    icon = {
                        MaskedIcon(Res.drawable.low_priority, color = IconMaskColors.IconLightOrange)
                    },
                    summary = { Text(uiState.muxConcurrency.toString()) },
                    valueToText = { it.toString() },
                    textField = { state, onOk ->
                        UIntegerTextField(state, onOk, minValue = 1, maxValue = 128)
                    },
                )
            }
        }
    }
}
