<?php
require_once "db.php";

$data = json_decode(file_get_contents("php://input"), true);
if (!is_array($data) || empty($data)) {
    $data = $_POST;
}

$user_id     = trim($data["user_id"] ?? "");
$name        = trim($data["name"] ?? "");
$phone       = trim($data["phone"] ?? "");
$email       = trim($data["email"] ?? "");
$device_info = trim($data["device_info"] ?? "");

if ($user_id === "") {
    $user_id = "USR_" . time() . "_" . rand(100, 999);
}

$stmt = $conn->prepare(
    "INSERT INTO user_logins (user_id, name, phone, email, device_info) VALUES (?, ?, ?, ?, ?)"
);
$stmt->bind_param("sssss", $user_id, $name, $phone, $email, $device_info);

if ($stmt->execute()) {
    echo json_encode([
        "status" => "success",
        "message" => "Saved",
        "inserted_id" => $stmt->insert_id,
        "user_id" => $user_id
    ]);
} else {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => $stmt->error]);
}

$stmt->close();
$conn->close();
?>