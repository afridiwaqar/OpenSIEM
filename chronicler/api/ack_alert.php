<?php
/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024–present
 Licensed under GNU GPL v3.0
 See LICENSE for details.
*/
require_once __DIR__.'/../config/auth.php';
require_once __DIR__.'/alerts/_events.php';
require_login();
require_perm('update');
require_csrf();

$in = json_decode(file_get_contents('php://input'), true) ?: [];
$id = (int)($in['id'] ?? 0);
if ($id) {
  $db = pdo();
  $stmt = $db->prepare("SELECT first_ack_at, is_active FROM alerts WHERE id=:id");
  $stmt->execute([':id' => $id]);
  $alert = $stmt->fetch(PDO::FETCH_ASSOC);
  $userId = (int)(current_user()['user_id'] ?? 0);
  $stmt = $db->prepare("UPDATE alerts SET is_active=false, acknowledged_time=COALESCE(acknowledged_time, NOW()),
                        first_ack_at=COALESCE(first_ack_at, NOW()), acknowledged_by=COALESCE(acknowledged_by, :user_id)
                        WHERE id=:id");
  $stmt->bindValue(':user_id', $userId ?: null, $userId ? PDO::PARAM_INT : PDO::PARAM_NULL);
  $stmt->bindValue(':id', $id, PDO::PARAM_INT);
  $stmt->execute();
  if ($alert && ($alert['first_ack_at'] === null || $alert['is_active'])) {
    record_alert_event($db, $id, $userId, 'acknowledged');
  }
}
json_out(['ok'=>true]);
