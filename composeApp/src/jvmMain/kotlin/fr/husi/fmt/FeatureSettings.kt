package fr.husi.fmt

import kotlin.reflect.KMutableProperty1

internal fun <T : AbstractBean> T.copyFeatureFlag(
    other: T,
    prop: KMutableProperty1<T, Boolean>,
    defaultValue: Boolean = false,
) {
    val current = prop.get(this)
    if (current != defaultValue) {
        prop.set(other, current)
    }
}

internal fun <T : AbstractBean> T.copyFeatureIfBlank(
    other: T,
    prop: KMutableProperty1<T, String>,
) {
    val current = prop.get(this)
    if (current.isNotBlank() && prop.get(other).isBlank()) {
        prop.set(other, current)
    }
}

internal fun <T : AbstractBean, V> T.copyFeatureIfDefault(
    other: T,
    prop: KMutableProperty1<T, V>,
    defaultValue: V,
) {
    val current = prop.get(this)
    if (current != defaultValue && prop.get(other) == defaultValue) {
        prop.set(other, current)
    }
}
