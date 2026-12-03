@file:Suppress("ClassName")

package fr.husi.database

import androidx.room3.DeleteColumn
import androidx.room3.migration.AutoMigrationSpec
import androidx.room3.migration.Migration
import androidx.sqlite.SQLiteConnection
import androidx.sqlite.execSQL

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

private val FORK_PROXY_ENTITY_COLUMNS = listOf(
    "ssrBean",
    "trojanGoBean",
    "ikev2Bean",
    "customPluginBean",
)

private suspend fun ensureForkProxyEntityColumns(connection: SQLiteConnection) {
    val existing = mutableSetOf<String>()
    connection.prepare("PRAGMA table_info(`proxy_entities`)").use { statement ->
        while (statement.step()) {
            existing.add(statement.getText(1))
        }
    }
    for (column in FORK_PROXY_ENTITY_COLUMNS) {
        if (column !in existing) {
            connection.execSQL("ALTER TABLE `proxy_entities` ADD COLUMN `$column` BLOB DEFAULT NULL")
        }
    }
}

object SagerDatabase_Migration_25_28 : Migration(25, 28) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureForkProxyEntityColumns(connection)
    }
}

object SagerDatabase_Migration_26_28 : Migration(26, 28) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureForkProxyEntityColumns(connection)
    }
}

object SagerDatabase_Migration_27_28 : Migration(27, 28) {
    override suspend fun migrate(connection: SQLiteConnection) {
        ensureForkProxyEntityColumns(connection)
    }
}

