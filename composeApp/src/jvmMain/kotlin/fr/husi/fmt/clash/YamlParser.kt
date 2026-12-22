package fr.husi.fmt.clash

object YamlParser {

    private data class Line(val indent: Int, val text: String)

    fun parse(yamlText: String): Any? {
        val lines = mutableListOf<Line>()

        for (raw in yamlText.lineSequence()) {
            val lineWithoutComment = removeComment(raw)
            val trimmed = lineWithoutComment.trim()
            if (trimmed.isEmpty() || trimmed == "---" || trimmed == "...") continue

            val indent = countIndent(lineWithoutComment)
            lines.add(Line(indent, trimmed))
        }

        if (lines.isEmpty()) return null

        return parseBlock(lines, 0).first
    }

    private fun countIndent(line: String): Int {
        var indent = 0
        for (c in line) {
            when (c) {
                ' ' -> indent++
                '\t' -> indent += 2
                else -> break
            }
        }
        return indent
    }

    private fun removeComment(line: String): String {
        var inSingleQuote = false
        var inDoubleQuote = false
        var escape = false

        for (i in line.indices) {
            val c = line[i]
            if (escape) {
                escape = false
                continue
            }
            if (c == '\\' && inDoubleQuote) {
                escape = true
                continue
            }
            if (c == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote
            } else if (c == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote
            } else if (c == '#' && !inSingleQuote && !inDoubleQuote) {
                if (i == 0 || line[i - 1].isWhitespace()) {
                    return line.substring(0, i)
                }
            }
        }
        return line
    }

    private fun isSeqItem(text: String): Boolean = text.startsWith("- ") || text == "-"

    private fun parseBlock(lines: List<Line>, startIndex: Int): Pair<Any?, Int> {
        if (startIndex >= lines.size) return Pair(null, startIndex)

        val firstLine = lines[startIndex]
        return if (isSeqItem(firstLine.text)) {
            parseBlockSequence(lines, startIndex, firstLine.indent)
        } else {
            parseBlockMapping(lines, startIndex, firstLine.indent)
        }
    }

    /**
     * Parses a `key: value` entry (optionally followed by a nested block indented deeper than [parentIndent]).
     * Returns the next line index if [text] contained an unquoted colon, or `null` otherwise.
     */
    private fun parseKeyValueEntry(
        lines: List<Line>,
        index: Int,
        text: String,
        parentIndent: Int,
        targetMap: MutableMap<String, Any?>,
    ): Int? {
        val colonIdx = findUnquotedColon(text)
        if (colonIdx < 0) return null

        val key = unquote(text.substring(0, colonIdx).trim())
        val valText = text.substring(colonIdx + 1).trim()
        return if (valText.isEmpty()) {
            if (index + 1 < lines.size && lines[index + 1].indent > parentIndent) {
                val [subVal, nextIdx] = parseBlock(lines, index + 1)
                targetMap[key] = subVal
                nextIdx
            } else {
                targetMap[key] = null
                index + 1
            }
        } else {
            targetMap[key] = parseScalar(valText)
            index + 1
        }
    }

    private fun parseBlockSequence(lines: List<Line>, startIndex: Int, seqIndent: Int): Pair<List<Any?>, Int> {
        val list = mutableListOf<Any?>()
        var index = startIndex

        while (index < lines.size) {
            val line = lines[index]
            if (line.indent < seqIndent) break
            if (line.indent > seqIndent && !isSeqItem(line.text)) {
                index++
                continue
            }
            if (!isSeqItem(line.text)) break

            val itemText = line.text.removePrefix("-").trim()
            if (itemText.isEmpty()) {
                if (index + 1 < lines.size && lines[index + 1].indent > seqIndent) {
                    val [itemVal, nextIdx] = parseBlock(lines, index + 1)
                    list.add(itemVal)
                    index = nextIdx
                } else {
                    list.add(null)
                    index++
                }
            } else if (itemText.startsWith("{") || itemText.startsWith("[")) {
                list.add(parseScalar(itemText))
                index++
            } else {
                val mapItem = mutableMapOf<String, Any?>()
                val afterFirst = parseKeyValueEntry(lines, index, itemText, seqIndent, mapItem)
                if (afterFirst == null) {
                    list.add(parseScalar(itemText))
                    index++
                } else {
                    index = afterFirst
                    val mapItemIndent = line.indent
                    while (index < lines.size) {
                        val subLine = lines[index]
                        if (subLine.indent <= seqIndent) break
                        if (subLine.indent == mapItemIndent && isSeqItem(subLine.text)) break
                        index = parseKeyValueEntry(lines, index, subLine.text, subLine.indent, mapItem)
                            ?: (index + 1)
                    }
                    list.add(mapItem)
                }
            }
        }

        return Pair(list, index)
    }

    private fun parseBlockMapping(lines: List<Line>, startIndex: Int, mapIndent: Int): Pair<Map<String, Any?>, Int> {
        val map = mutableMapOf<String, Any?>()
        var index = startIndex

        while (index < lines.size) {
            val line = lines[index]
            if (line.indent < mapIndent) break
            if (line.indent > mapIndent) {
                index++
                continue
            }
            index = parseKeyValueEntry(lines, index, line.text, mapIndent, map) ?: (index + 1)
        }

        return Pair(map, index)
    }

    private fun prevNonWhitespaceChar(s: String, beforeIndex: Int): Char? {
        for (j in beforeIndex - 1 downTo 0) {
            if (!s[j].isWhitespace()) return s[j]
        }
        return null
    }

    private fun findUnquotedColon(s: String, isFlow: Boolean = false): Int {
        var inSingle = false
        var inDouble = false
        var escape = false
        var bracketDepth = 0

        for (i in s.indices) {
            val c = s[i]
            if (escape) {
                escape = false
                continue
            }
            if (c == '\\' && inDouble) {
                escape = true
                continue
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble
            } else if (!inSingle && !inDouble) {
                if (c == '[' || c == '{') {
                    bracketDepth++
                } else if (c == ']' || c == '}') {
                    if (bracketDepth > 0) bracketDepth--
                } else if (c == ':' && bracketDepth == 0) {
                    val prevChar = prevNonWhitespaceChar(s, i)
                    val keyWasQuoted = prevChar == '"' || prevChar == '\''
                    if (isFlow || keyWasQuoted || i == s.length - 1 ||
                        s[i + 1].isWhitespace() || s[i + 1] == '{' || s[i + 1] == '[' ||
                        s[i + 1] == '"' || s[i + 1] == '\''
                    ) {
                        return i
                    }
                }
            }
        }
        return -1
    }

    fun parseScalar(s: String): Any? {
        val trimmed = s.trim()
        if (trimmed.isEmpty() || trimmed == "null" || trimmed == "~") return null

        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return parseFlowMapping(trimmed)
        }
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            return parseFlowSequence(trimmed)
        }

        if (trimmed.length >= 2 &&
            ((trimmed.startsWith("\"") && trimmed.endsWith("\"")) ||
                (trimmed.startsWith("'") && trimmed.endsWith("'")))
        ) {
            return unquote(trimmed)
        }

        if (trimmed.equals("true", ignoreCase = true) || trimmed.equals("yes", ignoreCase = true)) return true
        if (trimmed.equals("false", ignoreCase = true) || trimmed.equals("no", ignoreCase = true)) return false

        trimmed.toLongOrNull()?.let { return it }
        trimmed.toDoubleOrNull()?.let { return it }

        return trimmed
    }

    private fun parseFlowMapping(s: String): Map<String, Any?> {
        val inner = s.substring(1, s.length - 1).trim()
        if (inner.isEmpty()) return emptyMap()

        val map = mutableMapOf<String, Any?>()
        for (token in splitFlowTokens(inner)) {
            val colonIdx = findUnquotedColon(token, isFlow = true)
            if (colonIdx >= 0) {
                val k = unquote(token.substring(0, colonIdx).trim())
                val vText = token.substring(colonIdx + 1).trim()
                map[k] = parseScalar(vText)
            }
        }
        return map
    }

    private fun parseFlowSequence(s: String): List<Any?> {
        val inner = s.substring(1, s.length - 1).trim()
        if (inner.isEmpty()) return emptyList()

        return splitFlowTokens(inner).map { parseScalar(it) }
    }

    private fun splitFlowTokens(s: String): List<String> {
        val tokens = mutableListOf<String>()
        var inSingle = false
        var inDouble = false
        var escape = false
        var bracketDepth = 0
        val current = StringBuilder()

        for (i in s.indices) {
            val c = s[i]
            if (escape) {
                current.append(c)
                escape = false
                continue
            }
            if (c == '\\' && inDouble) {
                current.append(c)
                escape = true
                continue
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble
            } else if (!inSingle && !inDouble) {
                if (c == '[' || c == '{') {
                    bracketDepth++
                } else if (c == ']' || c == '}') {
                    if (bracketDepth > 0) bracketDepth--
                }

                if (c == ',' && bracketDepth == 0) {
                    tokens.add(current.toString().trim())
                    current.clear()
                    continue
                }
            }
            current.append(c)
        }
        if (current.isNotBlank()) {
            tokens.add(current.toString().trim())
        }
        return tokens
    }

    private fun unquote(s: String): String {
        val trimmed = s.trim()
        if (trimmed.length >= 2) {
            if (trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
                return unescapeDoubleQuoted(trimmed.substring(1, trimmed.length - 1))
            }
            if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
                return trimmed.substring(1, trimmed.length - 1).replace("''", "'")
            }
        }
        return trimmed
    }

    private fun unescapeDoubleQuoted(inner: String): String {
        if ('\\' !in inner) return inner
        val sb = StringBuilder(inner.length)
        var i = 0
        while (i < inner.length) {
            val c = inner[i]
            if (c == '\\' && i + 1 < inner.length) {
                when (val next = inner[i + 1]) {
                    '"', '\\' -> {
                        sb.append(next)
                        i += 2
                    }
                    'n' -> {
                        sb.append('\n')
                        i += 2
                    }
                    't' -> {
                        sb.append('\t')
                        i += 2
                    }
                    else -> {
                        sb.append(c)
                        i++
                    }
                }
            } else {
                sb.append(c)
                i++
            }
        }
        return sb.toString()
    }
}
