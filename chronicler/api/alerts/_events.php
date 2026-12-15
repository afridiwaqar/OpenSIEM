<?php
function record_alert_event(PDO $db, int $alertId, int $actorId, string $kind, ?int $fromUserId = null, ?int $toUserId = null): void {
    $st = $db->prepare("INSERT INTO alert_events (alert_id, happened_at, actor_id, kind, from_user_id, to_user_id)
                        VALUES (?, now(), ?, ?, ?, ?)");
    $st->execute([$alertId, $actorId ?: null, $kind, $fromUserId, $toUserId]);
}
