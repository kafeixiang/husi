@file:Suppress("ClassName")

package fr.husi.database

import androidx.room3.DeleteColumn
import androidx.room3.migration.AutoMigrationSpec
import androidx.room3.migration.Migration
import androidx.sqlite.SQLiteConnection
import androidx.sqlite.execSQL
import fr.husi.fmt.singbox.SingBoxConstants

@DeleteColumn.Entries(
    DeleteColumn(
        tableName = "proxy_entities",
        columnName = "nekoBean",
    ),
)
class SagerDatabase_Migration_2_3 : AutoMigrationSpec

object SagerDatabase_Migration_3_4 : Migration(3, 4) {
    override suspend fun migrate(connection: SQLiteConnection) {
        connection.execSQL("""ALTER TABLE `rules` ADD `clientType` TEXT NOT NULL DEFAULT ''""")
    }
}

object SagerDatabase_Migration_4_5 : Migration(4, 5) {
    override suspend fun migrate(connection: SQLiteConnection) {
        connection.execSQL("""ALTER TABLE `rules` ADD `clashMode` TEXT NOT NULL DEFAULT ''""")
    }
}

@DeleteColumn.Entries(
    DeleteColumn(
        tableName = "proxy_entities",
        columnName = "trojanGoBean",
    ),
    DeleteColumn(
        tableName = "rules",
        columnName = "ruleSet",
    ),
)
class SagerDatabase_Migration_5_6 : AutoMigrationSpec

object SagerDatabase_Migration_6_7 : Migration(6, 7) {
    override suspend fun migrate(connection: SQLiteConnection) {
        connection.execSQL("DELETE FROM proxy_entities WHERE type = " + ProxyEntity.TYPE_TROJAN_GO.toString())
        connection.execSQL("DELETE FROM proxy_entities WHERE type = " + ProxyEntity.TYPE_NEKO.toString())
    }
}

@DeleteColumn.Entries(
    DeleteColumn(
        tableName = "proxy_groups",
        columnName = "isSelector",
    ),
)
class SagerDatabase_Migration_12_13 : AutoMigrationSpec

@DeleteColumn.Entries(
    DeleteColumn(
        tableName = "proxy_entities",
        columnName = "uuid",
    ),
)
class SagerDatabase_Migration_14_15 : AutoMigrationSpec

@DeleteColumn.Entries(
    DeleteColumn(
        tableName = "proxy_groups",
        columnName = "frontProxy",
    ),
    DeleteColumn(
        tableName = "proxy_groups",
        columnName = "landingProxy",
    ),
)
class SagerDatabase_Migration_22_23 : AutoMigrationSpec

private const val COL_SSTP_BEAN = "sstpBean"

private data class RuleColumnSpec(
    val name: String,
    val definition: String,
    val selectExpr: String = "`$name`",
)

private suspend fun readTableColumns(
    connection: SQLiteConnection,
    tableName: String,
): Map<String, String> {
    val columns = linkedMapOf<String, String>()
    connection.prepare("PRAGMA table_info(`$tableName`)").use { statement ->
        while (statement.step()) {
            columns[statement.getText(1)] = statement.getText(2)
        }
    }
    return columns
}

private fun isLegacyRulesSchema(existingColumns: Map<String, String>): Boolean =
    "tlsRecordFragment" in existingColumns ||
        !existingColumns["tlsFragment"].equals("TEXT", ignoreCase = true)

private fun buildTlsFragmentSelectExpr(existingColumns: Map<String, String>): String {
    val hasTlsRecordFragment = "tlsRecordFragment" in existingColumns
    val tlsFragmentIsText = existingColumns["tlsFragment"].equals("TEXT", ignoreCase = true)
    return when {
        tlsFragmentIsText && !hasTlsRecordFragment -> "`tlsFragment`"
        hasTlsRecordFragment ->
            """
            CASE
                WHEN `tlsFragment` != 0 THEN '${SingBoxConstants.TLS_FRAGMENT_SEGMENT}'
                WHEN `tlsRecordFragment` != 0 THEN '${SingBoxConstants.TLS_FRAGMENT_RECORD}'
                ELSE ''
            END
            """.trimIndent()
        else ->
            """
            CASE
                WHEN `tlsFragment` != 0 THEN '${SingBoxConstants.TLS_FRAGMENT_SEGMENT}'
                ELSE ''
            END
            """.trimIndent()
    }
}

private fun buildRuleColumnSpecs(
    existingColumns: Map<String, String>,
    includeResolveRouteOnly: Boolean,
    includeOutboundParameters: Boolean,
): List<RuleColumnSpec> = buildList {
    add(RuleColumnSpec("id", "INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL"))
    add(RuleColumnSpec("name", "TEXT NOT NULL"))
    add(RuleColumnSpec("userOrder", "INTEGER NOT NULL"))
    add(RuleColumnSpec("enabled", "INTEGER NOT NULL"))
    add(RuleColumnSpec("invert", "INTEGER NOT NULL DEFAULT 0"))
    add(RuleColumnSpec("domains", "TEXT NOT NULL"))
    add(RuleColumnSpec("ip", "TEXT NOT NULL"))
    add(RuleColumnSpec("port", "TEXT NOT NULL"))
    add(RuleColumnSpec("sourcePort", "TEXT NOT NULL"))
    add(RuleColumnSpec("network", "TEXT NOT NULL"))
    add(RuleColumnSpec("source", "TEXT NOT NULL"))
    add(RuleColumnSpec("protocol", "TEXT NOT NULL"))
    add(RuleColumnSpec("clientType", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("packages", "TEXT NOT NULL"))
    add(RuleColumnSpec("packageNameRegex", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("ssid", "TEXT NOT NULL"))
    add(RuleColumnSpec("bssid", "TEXT NOT NULL"))
    add(RuleColumnSpec("clashMode", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("networkType", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("networkIsExpensive", "INTEGER NOT NULL DEFAULT 0"))
    add(RuleColumnSpec("networkInterfaceAddress", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("action", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("dnsOnly", "INTEGER NOT NULL DEFAULT 0"))
    add(RuleColumnSpec("outbound", "INTEGER NOT NULL"))
    if (includeOutboundParameters) {
        add(
            RuleColumnSpec(
                name = "outboundParameters",
                definition = "TEXT NOT NULL DEFAULT ''",
                selectExpr = if ("outboundParameters" in existingColumns) "`outboundParameters`" else "''",
            ),
        )
    }
    add(RuleColumnSpec("overrideAddress", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("overridePort", "INTEGER NOT NULL DEFAULT 0"))
    add(RuleColumnSpec("tlsFragment", "TEXT NOT NULL DEFAULT ''", buildTlsFragmentSelectExpr(existingColumns)))
    add(RuleColumnSpec("tlsFragmentFallbackDelay", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("tlsSpoof", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("tlsSpoofMethod", "TEXT NOT NULL DEFAULT ''"))
    if (includeResolveRouteOnly) {
        add(
            RuleColumnSpec(
                name = "resolveRouteOnly",
                definition = "INTEGER NOT NULL DEFAULT 0",
                selectExpr = if ("resolveRouteOnly" in existingColumns) "`resolveRouteOnly`" else "0",
            ),
        )
    }
    add(RuleColumnSpec("resolveStrategy", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("resolveDisableCache", "INTEGER NOT NULL DEFAULT 0"))
    add(RuleColumnSpec("resolveRewriteTTL", "INTEGER NOT NULL DEFAULT -1"))
    add(RuleColumnSpec("resolveClientSubnet", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("sniffTimeout", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("sniffers", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("customConfig", "TEXT NOT NULL DEFAULT ''"))
    add(RuleColumnSpec("customDnsConfig", "TEXT NOT NULL DEFAULT ''"))
}

private suspend fun rebuildRulesTable(
    connection: SQLiteConnection,
    existingColumns: Map<String, String>,
    includeResolveRouteOnly: Boolean,
    includeOutboundParameters: Boolean,
) {
    val columns = buildRuleColumnSpecs(
        existingColumns = existingColumns,
        includeResolveRouteOnly = includeResolveRouteOnly,
        includeOutboundParameters = includeOutboundParameters,
    )
    val columnDefs = columns.joinToString(",\n            ") { "`${it.name}` ${it.definition}" }
    val insertCols = columns.joinToString(", ") { "`${it.name}`" }
    val selectExprs = columns.joinToString(",\n            ") { it.selectExpr }

    connection.execSQL(
        """
        CREATE TABLE IF NOT EXISTS `_new_rules` (
            $columnDefs
        )
        """.trimIndent(),
    )
    connection.execSQL(
        """
        INSERT INTO `_new_rules` ($insertCols)
        SELECT
            $selectExprs
        FROM `rules`
        """.trimIndent(),
    )
    connection.execSQL("DROP TABLE `rules`")
    connection.execSQL("ALTER TABLE `_new_rules` RENAME TO `rules`")
}

private suspend fun ensureProxyEntityColumn(
    connection: SQLiteConnection,
    existingColumns: Map<String, String>,
    column: String,
) {
    if (column !in existingColumns) {
        connection.execSQL("ALTER TABLE `proxy_entities` ADD COLUMN `$column` BLOB DEFAULT NULL")
    }
}

object SagerDatabase_Migration_27_28 : Migration(27, 28) {
    override suspend fun migrate(connection: SQLiteConnection) {
        val ruleColumns = readTableColumns(connection, "rules")
        rebuildRulesTable(
            connection = connection,
            existingColumns = ruleColumns,
            includeResolveRouteOnly = false,
            includeOutboundParameters = false,
        )
        val proxyColumns = readTableColumns(connection, "proxy_entities")
        ensureProxyEntityColumn(connection, proxyColumns, COL_SSTP_BEAN)
    }
}

private val FORK_PROXY_ENTITY_COLUMNS = listOf(
    "ssrBean",
    "trojanGoBean",
    "netBirdBean",
    COL_SSTP_BEAN,
    "ikev2Bean",
    "customPluginBean",
)

private suspend fun ensureForkProxyEntityColumns(connection: SQLiteConnection) {
    val existing = readTableColumns(connection, "proxy_entities")
    for (column in FORK_PROXY_ENTITY_COLUMNS) {
        ensureProxyEntityColumn(connection, existing, column)
    }
}

private suspend fun ensureLatestRulesSchema(connection: SQLiteConnection) {
    val existing = readTableColumns(connection, "rules")
    if (isLegacyRulesSchema(existing)) {
        rebuildRulesTable(
            connection = connection,
            existingColumns = existing,
            includeResolveRouteOnly = true,
            includeOutboundParameters = true,
        )
    } else {
        if ("resolveRouteOnly" !in existing) {
            connection.execSQL("ALTER TABLE `rules` ADD COLUMN `resolveRouteOnly` INTEGER NOT NULL DEFAULT 0")
        }
        if ("outboundParameters" !in existing) {
            connection.execSQL("ALTER TABLE `rules` ADD COLUMN `outboundParameters` TEXT NOT NULL DEFAULT ''")
        }
    }
}

object SagerDatabase_Migration_29_30 : Migration(29, 30) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureLatestRulesSchema(connection)
        ensureForkProxyEntityColumns(connection)
    }
}

object SagerDatabase_Migration_30_31 : Migration(30, 31) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureLatestRulesSchema(connection)
        ensureForkProxyEntityColumns(connection)
    }
}

object SagerDatabase_Migration_31_32 : Migration(31, 32) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureLatestRulesSchema(connection)
        ensureForkProxyEntityColumns(connection)
    }
}
