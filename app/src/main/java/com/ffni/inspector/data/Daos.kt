package com.ffni.inspector.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Update
import com.ffni.inspector.analysis.AnalysisEvent
import kotlinx.coroutines.flow.Flow

@Dao
interface SessionDao {
    @Insert
    suspend fun insert(session: SessionEntity): Long

    @Update
    suspend fun update(session: SessionEntity)

    @Query("SELECT * FROM sessions ORDER BY startedAt DESC")
    fun observeAll(): Flow<List<SessionEntity>>

    @Query("SELECT * FROM sessions WHERE id = :id")
    fun observe(id: Long): Flow<SessionEntity?>

    @Query("SELECT * FROM sessions WHERE id = :id")
    suspend fun get(id: Long): SessionEntity?

    @Query("SELECT * FROM sessions ORDER BY startedAt DESC LIMIT 1")
    suspend fun latest(): SessionEntity?

    @Query("SELECT * FROM sessions ORDER BY startedAt DESC LIMIT 1")
    fun observeLatest(): Flow<SessionEntity?>

    @Query("DELETE FROM sessions WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("SELECT * FROM sessions ORDER BY startedAt DESC")
    suspend fun allSessions(): List<SessionEntity>

    @Query("DELETE FROM sessions")
    suspend fun deleteAll()
}

@Dao
interface EventDao {
    @Insert
    suspend fun insert(event: EventEntity): Long

    @Insert
    suspend fun insertAll(events: List<EventEntity>)

    @Query("SELECT * FROM events WHERE sessionId = :sessionId ORDER BY timestamp ASC, id ASC")
    suspend fun allForSession(sessionId: Long): List<EventEntity>

    /**
     * Lightweight projection for analysis. Packet/header hex columns are
     * intentionally excluded so large sessions do not load tens of megabytes
     * of decoder text into memory.
     */
    @Query(
        """
        SELECT id, timestamp, kind, protocol, direction, localIp, localPort,
               remoteIp, remotePort, sizeBytes, connectionId, hostname, state,
               attribution, detail
        FROM events
        WHERE sessionId = :sessionId
        ORDER BY timestamp ASC, id ASC
        """
    )
    suspend fun analysisEvents(sessionId: Long): List<AnalysisEvent>

    @Query(
        """
        SELECT * FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        ORDER BY timestamp DESC, id DESC
        LIMIT :limit
        """
    )
    fun observePackets(sessionId: Long, limit: Int): Flow<List<EventEntity>>

    @Query(
        """
        SELECT * FROM events
        WHERE sessionId = :sessionId
          AND (:kind = 'ALL'
               OR (:kind = 'CONNECTION' AND kind IN ('CONNECTION_OPEN', 'CONNECTION_CLOSE'))
               OR kind = :kind)
          AND (:protocol = 'ALL' OR protocol = :protocol)
          AND (:direction = 'ALL' OR direction = :direction)
          AND timestamp >= :fromTimestamp
          AND (
            :query = ''
            OR remoteIp LIKE '%' || :query || '%'
            OR hostname LIKE '%' || :query || '%'
            OR connectionId LIKE '%' || :query || '%'
            OR COALESCE(detail, '') LIKE '%' || :query || '%'
            OR state LIKE '%' || :query || '%'
          )
        ORDER BY
          CASE WHEN :sortKey = 'bytes' THEN sizeBytes ELSE timestamp END DESC,
          timestamp DESC,
          id DESC
        LIMIT :limit
        """
    )
    fun observeExplore(
        sessionId: Long,
        kind: String,
        protocol: String,
        direction: String,
        query: String,
        sortKey: String,
        fromTimestamp: Long,
        limit: Int
    ): Flow<List<EventEntity>>

    @Query(
        """
        SELECT * FROM events
        WHERE sessionId = :sessionId AND kind = 'DNS'
        ORDER BY timestamp DESC, id DESC
        LIMIT :limit
        """
    )
    fun observeDns(sessionId: Long, limit: Int): Flow<List<EventEntity>>

    @Query(
        """
        SELECT * FROM events
        WHERE sessionId = :sessionId AND kind = 'GAME_EVENT'
        ORDER BY timestamp ASC, id ASC
        """
    )
    fun observeTimeline(sessionId: Long): Flow<List<EventEntity>>

    @Query(
        """
        SELECT * FROM events
        WHERE sessionId = :sessionId AND timestamp BETWEEN :from AND :to
        ORDER BY timestamp ASC, id ASC
        LIMIT :limit
        """
    )
    suspend fun eventsBetween(sessionId: Long, from: Long, to: Long, limit: Int): List<EventEntity>

    @Query(
        """
        SELECT protocol, COUNT(*) AS count, COALESCE(SUM(sizeBytes), 0) AS bytes
        FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        GROUP BY protocol
        ORDER BY count DESC
        """
    )
    suspend fun protocolAggregates(sessionId: Long): List<ProtocolAgg>

    @Query(
        """
        SELECT protocol, COUNT(*) AS count, COALESCE(SUM(sizeBytes), 0) AS bytes
        FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
          AND timestamp BETWEEN :from AND :to
        GROUP BY protocol
        ORDER BY count DESC
        """
    )
    suspend fun protocolAggregatesBetween(
        sessionId: Long,
        from: Long,
        to: Long
    ): List<ProtocolAgg>

    @Query(
        """
        SELECT direction, COUNT(*) AS count, COALESCE(SUM(sizeBytes), 0) AS bytes
        FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        GROUP BY direction
        """
    )
    suspend fun directionAggregates(sessionId: Long): List<DirectionAgg>

    @Query(
        """
        SELECT remoteIp, COUNT(*) AS count, COALESCE(SUM(sizeBytes), 0) AS bytes
        FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        GROUP BY remoteIp
        ORDER BY bytes DESC
        LIMIT :limit
        """
    )
    suspend fun topDestinations(sessionId: Long, limit: Int): List<DestinationAgg>

    @Query(
        """
        SELECT COUNT(*) FROM events
        WHERE sessionId = :sessionId AND kind = :kind
        """
    )
    suspend fun countByKind(sessionId: Long, kind: String): Long

    @Query(
        """
        SELECT COUNT(*) FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        """
    )
    suspend fun packetCount(sessionId: Long): Long

    @Query(
        """
        SELECT COALESCE(SUM(sizeBytes), 0) FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        """
    )
    suspend fun totalPacketBytes(sessionId: Long): Long

    @Query(
        """
        SELECT CASE
                 WHEN sizeBytes < 128 THEN '<128B'
                 WHEN sizeBytes < 512 THEN '128-511B'
                 WHEN sizeBytes < 1024 THEN '512-1023B'
                 ELSE '>=1024B'
               END AS bucket,
               COUNT(*) AS count
        FROM events
        WHERE sessionId = :sessionId AND kind = 'PACKET'
        GROUP BY bucket
        ORDER BY MIN(sizeBytes)
        """
    )
    suspend fun sizeBuckets(sessionId: Long): List<SizeBucket>

    @Query("DELETE FROM events WHERE sessionId = :sessionId")
    suspend fun deleteForSession(sessionId: Long)

    @Query("SELECT * FROM events WHERE sessionId = :sessionId AND kind = 'PACKET' ORDER BY timestamp DESC, id DESC LIMIT :limit")
    suspend fun recentPackets(sessionId: Long, limit: Int): List<EventEntity>

    @Query("SELECT * FROM events WHERE sessionId = :sessionId AND kind = 'DNS' ORDER BY timestamp DESC, id DESC LIMIT :limit")
    suspend fun recentDns(sessionId: Long, limit: Int): List<EventEntity>

    @Query("DELETE FROM events")
    suspend fun deleteAll()
}

@Dao
interface IntelligenceDao {
    @Insert
    suspend fun insert(event: IntelligenceEventEntity): Long

    @Insert
    suspend fun insertAll(events: List<IntelligenceEventEntity>)

    @Query(
        """
        SELECT * FROM intelligence_events
        WHERE sessionId = :sessionId
        ORDER BY timestamp DESC, id DESC
        LIMIT :limit
        """
    )
    fun observeForSession(
        sessionId: Long,
        limit: Int
    ): Flow<List<IntelligenceEventEntity>>

    @Query(
        """
        SELECT * FROM intelligence_events
        WHERE sessionId = :sessionId
        ORDER BY timestamp ASC, id ASC
        """
    )
    suspend fun allForSession(sessionId: Long): List<IntelligenceEventEntity>

    @Query("SELECT COUNT(*) FROM intelligence_events WHERE sessionId = :sessionId")
    suspend fun countForSession(sessionId: Long): Long

    @Query("DELETE FROM intelligence_events WHERE sessionId = :sessionId")
    suspend fun deleteForSession(sessionId: Long)

    @Query("DELETE FROM intelligence_events")
    suspend fun deleteAll()
}
