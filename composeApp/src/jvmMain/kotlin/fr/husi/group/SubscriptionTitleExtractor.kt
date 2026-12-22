package fr.husi.group

import fr.husi.database.ProxyGroup
import fr.husi.ktx.b64DecodeToString
import fr.husi.ktx.blankAsNull
import fr.husi.ktx.unUrlSafe

object SubscriptionTitleExtractor {

    private val STRIPPABLE_EXTENSIONS = listOf(".yaml", ".yml", ".json", ".txt", ".conf")
    private val COMMENT_TITLE_PREFIXES = listOf("profile-title:", "subscription-title:", "title:")

    fun decodeHeaderTitle(rawHeader: String?): String? {
        if (rawHeader.isNullOrBlank()) return null
        var trimmed = rawHeader.trim()

        if (trimmed.startsWith("base64:", ignoreCase = true)) {
            val decoded = runCatching {
                trimmed.substring(7).trim().b64DecodeToString().trim()
            }.getOrNull()
            if (!decoded.isNullOrBlank()) return decoded
        }

        if (trimmed.startsWith("UTF-8''", ignoreCase = true)) {
            trimmed = trimmed.substring(7)
        }

        if (trimmed.contains("%")) {
            val decoded = runCatching {
                trimmed.unUrlSafe().trim()
            }.getOrNull()
            if (!decoded.isNullOrBlank()) return decoded
        }

        return trimmed.blankAsNull()
    }

    fun extractFilenameFromContentDisposition(disposition: String?): String? {
        if (disposition.isNullOrBlank()) return null

        val filename = extractDispositionParam(disposition, "filename*=")
            ?.let(::decodeHeaderTitle)
            ?.blankAsNull()
            ?: extractDispositionParam(disposition, "filename=")
                ?.trim()
                ?.removeSurrounding("\"")
                ?.removeSurrounding("'")
                ?.let(::decodeHeaderTitle)
                ?.blankAsNull()
            ?: return null

        return STRIPPABLE_EXTENSIONS
            .fold(filename) { acc, ext -> acc.removeSuffix(ext) }
            .trim()
            .blankAsNull()
    }

    fun extractTitleFromContent(content: String?): String? {
        if (content.isNullOrBlank()) return null
        for (line in content.lineSequence().take(30)) {
            val trimmed = line.trim()
            if (trimmed.startsWith("#")) {
                val comment = trimmed.removePrefix("#").trim()
                for (prefix in COMMENT_TITLE_PREFIXES) {
                    if (comment.startsWith(prefix, ignoreCase = true)) {
                        return decodeHeaderTitle(comment.substring(prefix.length).trim())
                    }
                }
            } else if (trimmed.startsWith("profile-title:", ignoreCase = true)) {
                return decodeHeaderTitle(trimmed.substring("profile-title:".length).trim())
            }
        }
        return null
    }

    fun extractTitle(
        profileTitleHeader: String?,
        contentDispositionHeader: String?,
        content: String?,
    ): String? {
        return decodeHeaderTitle(profileTitleHeader)
            ?: extractFilenameFromContentDisposition(contentDispositionHeader)
            ?: extractTitleFromContent(content)
    }

    fun applyExtractedTitle(
        proxyGroup: ProxyGroup,
        headerLookup: (String) -> String?,
        content: String? = null,
    ) {
        val extractedTitle = extractTitle(
            profileTitleHeader = headerLookup("profile-title") ?: headerLookup("subscription-title"),
            contentDispositionHeader = headerLookup("content-disposition"),
            content = content,
        )
        if (!extractedTitle.isNullOrBlank()) {
            proxyGroup.name = extractedTitle
        }
    }

    private fun extractDispositionParam(disposition: String, key: String): String? {
        val idx = disposition.indexOf(key, ignoreCase = true)
        if (idx < 0) return null
        return disposition.substring(idx + key.length).substringBefore(";")
    }
}
