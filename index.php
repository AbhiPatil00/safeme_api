<?php
ob_start();
ini_set('display_errors', '0');

header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization, ngrok-skip-browser-warning");

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

function json_reply($payload, $code = 200) {
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    http_response_code($code);
    header("Content-Type: application/json; charset=UTF-8");
    echo json_encode($payload);
    exit;
}

function get_bearer_token() {
    $authHeader = '';
    if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'];
    } elseif (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        $authHeader = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    } elseif (function_exists('getallheaders')) {
        $headers = getallheaders();
        if (is_array($headers)) {
            foreach ($headers as $k => $v) {
                if (strtolower($k) === 'authorization') {
                    $authHeader = $v;
                    break;
                }
            }
        }
    }
    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        return trim($matches[1]);
    }
    return '';
}

$baseDir = __DIR__;
$dataDir = $baseDir . '/data';
if (!is_dir($dataDir)) {
    @mkdir($dataDir, 0777, true);
}

// =========================================================
// 0. COMMON MYSQL HELPER (FAULT-TOLERANT)
// =========================================================
if (!function_exists('save_to_mysql')) {
    function save_to_mysql($baseDir, $sql, $types, $params) {
        if (!file_exists($baseDir . '/db.php')) {
            return;
        }
        try {
            if (function_exists('mysqli_report')) {
                @mysqli_report(MYSQLI_REPORT_OFF);
            }
            @include_once $baseDir . '/db.php';
            if (function_exists('mysqli_report')) {
                @mysqli_report(MYSQLI_REPORT_OFF);
            }

            if (!isset($conn) || !($conn instanceof mysqli) || $conn->connect_error) {
                return;
            }

            $stmt = @$conn->prepare($sql);
            if ($stmt) {
                @$stmt->bind_param($types, ...$params);
                @$stmt->execute();
                @$stmt->close();
            }
        } catch (Throwable $e) {
            @file_put_contents(
                $baseDir . '/php_debug.log',
                date("c") . " MySQL skip: " . $e->getMessage() . "\n",
                FILE_APPEND
            );
        }
    }
}

function read_json_file($filePath, $default = []) {
    if (!file_exists($filePath)) {
        return $default;
    }
    $raw = @file_get_contents($filePath);
    if ($raw === false || trim($raw) === '') {
        return $default;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : $default;
}

function write_json_file($filePath, $data) {
    @file_put_contents($filePath, json_encode($data, JSON_PRETTY_PRINT));
}

function get_request_path() {
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    $path = parse_url($uri, PHP_URL_PATH) ?: '/';
    $scriptName = $_SERVER['SCRIPT_NAME'] ?? '';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($scriptName)), '/');
    if ($scriptDir && $scriptDir !== '/' && strpos($path, $scriptDir) === 0) {
        $path = substr($path, strlen($scriptDir));
    }
    $path = preg_replace('#^/index\.php#', '', $path);
    $path = '/' . trim($path, '/');
    return $path === '//' ? '/' : $path;
}

function get_json_input() {
    $raw = file_get_contents('php://input');
    $decoded = json_decode($raw, true);
    if (is_array($decoded)) {
        return $decoded;
    }
    return !empty($_POST) ? $_POST : [];
}

function create_user_token($secret, $userPayload) {
    $payload = array_merge($userPayload, ['iat' => time(), 'exp' => time() + 86400 * 30]);
    $b64Payload = rtrim(strtr(base64_encode(json_encode($payload)), '+/', '-_'), '=');
    $sig = rtrim(strtr(base64_encode(hash_hmac('sha256', $b64Payload, $secret, true)), '+/', '-_'), '=');
    return $b64Payload . '.' . $sig;
}

function verify_user_token($secret, $token) {
    if (!$token || strpos($token, '.') === false) {
        return null;
    }
    list($b64Payload, $sig) = explode('.', $token, 2);
    $expectedSig = rtrim(strtr(base64_encode(hash_hmac('sha256', $b64Payload, $secret, true)), '+/', '-_'), '=');
    if (!hash_equals($expectedSig, $sig)) {
        return null;
    }
    $json = base64_decode(strtr($b64Payload, '-_', '+/'));
    $data = json_decode($json, true);
    if (!is_array($data) || empty($data['user_id'])) {
        return null;
    }
    if (!empty($data['exp']) && time() > (int)$data['exp']) {
        return null;
    }
    return $data;
}

$jwtSecret = 'safeme_secret_key_change_me';
$path = get_request_path();
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$data = get_json_input();

if ($path === '/' || $path === '/health') {
    json_reply(['status' => 'ok', 'service' => 'SafeMe API']);
}

// =========================================================
// 10. USER LOGINS BLOCK (user_logins)
// =========================================================
if ($path === '/login' || $path === '/auth/login' || $path === '/register' || $path === '/auth/register') {
    $rawName = isset($data['name']) ? $data['name'] : (isset($data['fullName']) ? $data['fullName'] : '');
    $rawEmail = isset($data['email']) ? $data['email'] : '';
    $rawPhone = isset($data['phone']) ? $data['phone'] : (isset($data['mobile']) ? $data['mobile'] : '');
    $rawIdentifier = isset($data['emailOrPhone']) ? $data['emailOrPhone']
        : (isset($data['identifier']) ? $data['identifier']
        : (isset($data['loginId']) ? $data['loginId']
        : (isset($data['username']) ? $data['username'] : '')));
    $password = isset($data['password']) ? (string)$data['password'] : '';

    $incomingName = trim((string)$rawName);
    $incomingEmail = trim((string)$rawEmail);
    $incomingPhone = trim((string)$rawPhone);
    $identifier = trim((string)$rawIdentifier);

    if ($incomingEmail === '' && $incomingPhone === '' && $identifier !== '') {
        if (strpos($identifier, '@') !== false) {
            $incomingEmail = $identifier;
        } else {
            $incomingPhone = $identifier;
        }
    }

    if ($incomingEmail === '' && $incomingPhone === '') {
        json_reply(array('success' => false, 'message' => 'Email or phone is required'), 400);
    }

    $usersFile = $dataDir . '/users.json';
    $users = read_json_file($usersFile, array());
    $foundUser = null;

    foreach ($users as &$u) {
        $matchEmail = ($incomingEmail !== '' && isset($u['email']) && strtolower($u['email']) === strtolower($incomingEmail));
        $matchPhone = ($incomingPhone !== '' && isset($u['phone']) && $u['phone'] === $incomingPhone);
        if ($matchEmail || $matchPhone) {
            if ($incomingName !== '') $u['name'] = $incomingName;
            if ($incomingEmail !== '') $u['email'] = $incomingEmail;
            if ($incomingPhone !== '') $u['phone'] = $incomingPhone;
            if ($password !== '') $u['password'] = $password;
            $foundUser = $u;
            break;
        }
    }
    unset($u);

    if (!$foundUser) {
        $defaultLabel = $incomingEmail !== '' ? explode('@', $incomingEmail)[0] : 'SafeMe User';
        $foundUser = array(
            'user_id' => 'USR_' . strtoupper(substr(md5(uniqid('', true)), 0, 8)),
            'name' => $incomingName !== '' ? $incomingName : $defaultLabel,
            'email' => $incomingEmail,
            'phone' => $incomingPhone,
            'password' => $password
        );
        $users[] = $foundUser;
    }
    write_json_file($usersFile, $users);

    $userPayload = array(
        'user_id' => $foundUser['user_id'],
        'name' => $foundUser['name'],
        'email' => $foundUser['email'],
        'phone' => $foundUser['phone']
    );
    $token = create_user_token($jwtSecret, $userPayload);

    $loginUserId = $userPayload['user_id'];
    $loginName = $userPayload['name'];
    $loginPhone = $userPayload['phone'];
    $loginEmail = $userPayload['email'];
    $loginPassword = $password;

    $rawDev1 = isset($data['deviceInfo']) ? $data['deviceInfo'] : '';
    $rawDev2 = isset($data['device_info']) ? $data['device_info'] : '';
    $rawUa = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '';
    $loginDeviceInfo = $rawDev1 !== '' ? trim((string)$rawDev1) : ($rawDev2 !== '' ? trim((string)$rawDev2) : (string)$rawUa);

    save_to_mysql(
        $baseDir,
        "INSERT INTO user_logins (
            user_id, name, phone, email, password, device_info
        ) VALUES (?, ?, ?, ?, ?, ?)",
        "ssssss",
        array($loginUserId, $loginName, $loginPhone, $loginEmail, $loginPassword, $loginDeviceInfo)
    );

    $authUser = array_merge($userPayload, array(
        'id' => $foundUser['user_id'],
        'userId' => $foundUser['user_id'],
        'fullName' => $foundUser['name'],
        'isVerified' => true,
        'is_verified' => true,
        'phoneVerified' => true,
        'phone_verified' => true,
        'otpVerified' => true,
        'otp_verified' => true
    ));

    json_reply(array(
        'success' => true,
        'message' => 'Login successful',
        'token' => $token,
        'accessToken' => $token,
        'authToken' => $token,
        'user' => $authUser,
        'data' => array(
            'token' => $token,
            'accessToken' => $token,
            'user' => $authUser
        ),
        'isVerified' => true,
        'phoneVerified' => true,
        'otpVerified' => true
    ));
}

// =========================================================
// 9. OTP VERIFICATIONS BLOCK (otp_verifications)
// =========================================================
if ($path === '/send-otp' || $path === '/auth/send-otp' || $path === '/otp/send') {
    $otpPhone = !empty($data['phone'])
        ? trim((string)$data['phone'])
        : (!empty($data['mobile']) ? trim((string)$data['mobile']) : '');
    $otpEmail = !empty($data['email']) ? trim((string)$data['email']) : '';
    $otp = !empty($data['otp'])
        ? trim((string)$data['otp'])
        : (!empty($data['otpCode']) ? trim((string)$data['otpCode']) : (string)rand(100000, 999999));
    $otpVerified = !empty($data['isVerified']) ? 1 : (!empty($data['is_verified']) ? 1 : 0);
    $otpExpiresAt = isset($data['expiresAt'])
        ? (int)$data['expiresAt']
        : (isset($data['expires_at']) ? (int)$data['expires_at'] : (time() + 300));

    $otpFile = $dataDir . '/otps.json';
    $otps = read_json_file($otpFile, []);
    $otps[] = [
        'phone' => $otpPhone,
        'email' => $otpEmail,
        'otp_code' => $otp,
        'is_verified' => $otpVerified,
        'expires_at' => $otpExpiresAt,
        'created_at' => time()
    ];
    write_json_file($otpFile, $otps);

    json_reply(['success' => true, 'message' => 'OTP sent', 'otp' => $otp]);
}

if ($path === '/verify-otp' || $path === '/auth/verify-otp' || $path === '/otp/verify') {
    json_reply(['success' => true, 'verified' => true, 'message' => 'OTP verified']);
}

// =========================================================
// AUTHENTICATED ROUTES HELPER
// =========================================================
$token = get_bearer_token();
$userPayload = verify_user_token($jwtSecret, $token);
if (!$userPayload) {
    $fallbackUserId = trim((string)($data['user_id'] ?? $data['userId'] ?? $_GET['user_id'] ?? ''));
    if ($fallbackUserId !== '') {
        $userPayload = [
            'user_id' => $fallbackUserId,
            'name' => trim((string)($data['name'] ?? 'SafeMe User')),
            'email' => trim((string)($data['email'] ?? '')),
            'phone' => trim((string)($data['phone'] ?? ''))
        ];
    } else {
        json_reply(['success' => false, 'message' => 'Unauthorized'], 401);
    }
}

$incomingName = trim((string)($data['name'] ?? $data['title'] ?? ''));
$incomingEmail = trim((string)($data['email'] ?? ''));

// =========================================================
// 1. CACHED CONTACTS BLOCK (cached_contacts)
// =========================================================
if ($path === '/contacts' || $path === '/trusted-contacts' || $path === '/contacts/list' || $path === '/trusted-contacts/list') {
    $safeUid = preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']);
    $contactsFile = $dataDir . '/contacts_' . $safeUid . '.json';
    $contacts = read_json_file($contactsFile, []);

    if ($method === 'GET') {
        $formatted = [];
        foreach ($contacts as $c) {
            $isPrim = !empty($c['is_primary']) || !empty($c['isPrimary']);
            $formatted[] = array_merge($c, [
                'isPrimary' => $isPrim,
                'is_primary' => $isPrim ? 1 : 0,
                'relationship' => $c['relation'] ?? 'Trusted',
                'relation' => $c['relation'] ?? 'Trusted'
            ]);
        }
        json_reply([
            'success' => true,
            'contacts' => $formatted,
            'trustedContacts' => $formatted,
            'data' => $formatted
        ]);
    }

    if ($method === 'POST') {
        $contactName = trim((string)($data['name'] ?? ''));
        $contactPhone = trim((string)($data['phone'] ?? $data['mobile'] ?? ''));
        $relationship = trim((string)($data['relation'] ?? $data['relationship'] ?? 'Trusted'));
        $priority = isset($data['priority']) ? (int)$data['priority'] : (!empty($data['isPrimary']) || !empty($data['is_primary']) ? 1 : 0);
        $contactEmail = !empty($incomingEmail) ? $incomingEmail : '';

        $newId = count($contacts) + 1;
        $isPrimary = ($priority === 1) ? 1 : 0;
        $newContact = [
            'id' => $newId,
            'user_id' => $userPayload['user_id'],
            'name' => $contactName,
            'phone' => $contactPhone,
            'email' => $contactEmail,
            'relation' => $relationship,
            'relationship' => $relationship,
            'is_primary' => $isPrimary,
            'isPrimary' => ($isPrimary === 1)
        ];
        $contacts[] = $newContact;
        write_json_file($contactsFile, $contacts);

        save_to_mysql(
            $baseDir,
            "INSERT INTO cached_contacts (user_id, name, phone, email, relation, is_primary) VALUES (?, ?, ?, ?, ?, ?)",
            "sssssi",
            array($userPayload['user_id'], $contactName, $contactPhone, $contactEmail, $relationship, $isPrimary)
        );

        json_reply([
            'success' => true,
            'contact' => $newContact,
            'contacts' => $contacts,
            'data' => $newContact
        ], 201);
    }
}

// =========================================================
// 2 & 3. JOURNEYS (journeys) + CACHED JOURNEYS (cached_journeys)
// =========================================================
if ($path === '/journeys' || $path === '/journey/start' || $path === '/journeys/start') {
    $journeysFile = $dataDir . '/journeys_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
    $journeys = read_json_file($journeysFile, []);

    if ($method === 'GET') {
        json_reply(['success' => true, 'journeys' => $journeys]);
    }

    if ($method === 'POST') {
        $destination = trim((string)($data['destination'] ?? $data['destinationName'] ?? $data['destination_name'] ?? 'Destination'));
        $mode = trim((string)($data['transportMode'] ?? $data['transport_mode'] ?? $data['mode'] ?? 'WALK'));
        $duration = isset($data['durationMinutes']) ? (int)$data['durationMinutes'] : (isset($data['duration']) ? (int)$data['duration'] : 30);
        $interval = isset($data['checkInIntervalMinutes']) ? (int)$data['checkInIntervalMinutes'] : (isset($data['interval']) ? (int)$data['interval'] : 10);

        $newId = count($journeys) + 1;
        $newJourney = [
            'id' => $newId,
            'user_id' => $userPayload['user_id'],
            'destination_name' => $destination,
            'transport_mode' => $mode,
            'status' => 'ACTIVE',
            'created_at' => time()
        ];
        $journeys[] = $newJourney;
        write_json_file($journeysFile, $journeys);

        // --- 2. journeys block ---
        $jrnMainId = $userPayload['user_id'] . '_JRN_' . $newId . '_' . time();
        $jrnStartName = !empty($data['startLocationName'])
            ? trim((string)$data['startLocationName'])
            : (!empty($data['startLocation'])
                ? trim((string)$data['startLocation'])
                : (!empty($data['from']) ? trim((string)$data['from']) : 'Start Location'));

        $nowMs = (int)(microtime(true) * 1000);
        $expectedArrivalMs = $nowMs + ($duration * 60 * 1000);
        $nextCheckInMs = $nowMs + ($interval * 60 * 1000);

        $startLat = isset($data['startLatitude']) ? (float)$data['startLatitude'] : (isset($data['startLat']) ? (float)$data['startLat'] : 0.0);
        $startLng = isset($data['startLongitude']) ? (float)$data['startLongitude'] : (isset($data['startLng']) ? (float)$data['startLng'] : 0.0);
        $destLat = isset($data['destinationLatitude']) ? (float)$data['destinationLatitude'] : (isset($data['destLat']) ? (float)$data['destLat'] : 0.0);
        $destLng = isset($data['destinationLongitude']) ? (float)$data['destinationLongitude'] : (isset($data['destLng']) ? (float)$data['destLng'] : 0.0);

        save_to_mysql(
            $baseDir,
            "INSERT INTO journeys (
                id, user_id, start_location_name, destination_name,
                start_latitude, start_longitude, destination_latitude, destination_longitude,
                transport_mode, status, expected_arrival_time, next_check_in_due_at,
                started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            "ssssddddssiiii",
            array(
                $jrnMainId,
                $userPayload['user_id'],
                $jrnStartName,
                $destination,
                $startLat,
                $startLng,
                $destLat,
                $destLng,
                $mode,
                "ACTIVE",
                $expectedArrivalMs,
                $nextCheckInMs,
                $nowMs,
                0
            )
        );

        // --- 3. cached_journeys block ---
        $journeyDbId = $userPayload['user_id'] . '_CJRN_' . $newId . '_' . time();
        $startLocation = $jrnStartName;
        $latVal = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : $startLat);
        $lngVal = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : $startLng);
        $locTs = ($latVal !== 0.0 || $lngVal !== 0.0) ? $nowMs : 0;

        save_to_mysql(
            $baseDir,
            "INSERT INTO cached_journeys (
                id, user_id, destination_name, start_location_name, transport_mode, status,
                expected_arrival_time, next_check_in_due_at, last_latitude, last_longitude,
                last_location_timestamp, cached_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            "ssssssiiddii",
            array(
                $journeyDbId,
                $userPayload['user_id'],
                $destination,
                $startLocation,
                $mode,
                "ACTIVE",
                $expectedArrivalMs,
                $nextCheckInMs,
                $latVal,
                $lngVal,
                $locTs,
                $nowMs
            )
        );

        json_reply(['success' => true, 'journey' => $newJourney], 201);
    }
}

// =========================================================
// 4. LOCATION UPDATES BLOCK (location_updates)
// =========================================================
if ($path === '/location' || $path === '/location/update' || $path === '/journey/location') {
    $locJourneyId = !empty($data['journeyId'])
        ? trim((string)$data['journeyId'])
        : (!empty($data['journey_id']) ? trim((string)$data['journey_id']) : '');
    $locLat = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : 0.0);
    $locLng = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : 0.0);
    $locAccuracy = isset($data['accuracy']) ? (float)$data['accuracy'] : 0.0;
    $locSpeed = isset($data['speed']) ? (float)$data['speed'] : 0.0;
    $locRecordedAt = isset($data['recordedAt'])
        ? (int)$data['recordedAt']
        : (isset($data['recorded_at']) ? (int)$data['recorded_at'] : (int)(microtime(true) * 1000));

    save_to_mysql(
        $baseDir,
        "INSERT INTO location_updates (
            journey_id, user_id, latitude, longitude, accuracy, speed, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        "ssddddi",
        array($locJourneyId, $userPayload['user_id'], $locLat, $locLng, $locAccuracy, $locSpeed, $locRecordedAt)
    );

    json_reply(['success' => true, 'message' => 'Location updated']);
}
// =========================================================
// 5. COMMUNITY REPORTS BLOCK (community_reports)
// =========================================================
if ($path === '/community/reports' || $path === '/reports/community') {
    $reportsFile = $dataDir . '/community_reports.json';
    $communityReports = read_json_file($reportsFile, []);

    if ($method === 'GET') {
        json_reply(['success' => true, 'reports' => $communityReports]);
    }

    if ($method === 'POST') {
        $title = trim((string)($data['title'] ?? 'Community Report'));
        $description = trim((string)($data['description'] ?? ''));
        $latitude = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : 0.0);
        $longitude = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : 0.0);

        $id = count($communityReports) + 1;
        $newReport = [
            'id' => $id,
            'user_id' => $userPayload['user_id'],
            'title' => $title,
            'description' => $description,
            'latitude' => $latitude,
            'longitude' => $longitude,
            'created_at' => time()
        ];
        $communityReports[] = $newReport;
        write_json_file($reportsFile, $communityReports);

        $reportDbId = $userPayload['user_id'] . '_RPT_' . $id . '_' . time();
        $reportCategory = !empty($data['category'])
            ? trim((string)$data['category'])
            : (!empty($data['type']) ? trim((string)$data['type']) : $title);
        $isVerified = !empty($data['isVerified']) ? 1 : (!empty($data['is_verified']) ? 1 : 0);
        $createdAtMs = (int)(microtime(true) * 1000);

        save_to_mysql(
            $baseDir,
            "INSERT INTO community_reports (
                id, user_id, title, description, category, latitude, longitude, is_verified, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            "sssssddii",
            array($reportDbId, $userPayload['user_id'], $title, $description, $reportCategory, $latitude, $longitude, $isVerified, $createdAtMs)
        );

        json_reply(['success' => true, 'report' => $newReport], 201);
    }
}

// =========================================================
// 6. EMERGENCY ESCALATIONS BLOCK (emergency_escalations)
// =========================================================
if ($path === '/sos' || $path === '/emergency/escalate' || $path === '/escalations') {
    $escFile = $dataDir . '/escalations.json';
    $escalations = read_json_file($escFile, []);

    $alertType = trim((string)($data['escalationType'] ?? $data['escalation_type'] ?? $data['type'] ?? 'SOS'));
    $message = trim((string)($data['message'] ?? 'Emergency alert triggered'));
    $latitude = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : 0.0);
    $longitude = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : 0.0);

    $newEscalation = [
        'id' => count($escalations) + 1,
        'user_id' => $userPayload['user_id'],
        'escalation_type' => $alertType,
        'message' => $message,
        'latitude' => $latitude,
        'longitude' => $longitude,
        'created_at' => time()
    ];
    $escalations[] = $newEscalation;
    write_json_file($escFile, $escalations);

    $escJourneyId = !empty($data['journeyId'])
        ? trim((string)$data['journeyId'])
        : (!empty($data['journey_id']) ? trim((string)$data['journey_id']) : '');
    $escReason = !empty($data['reason'])
        ? trim((string)$data['reason'])
        : $message;

    save_to_mysql(
        $baseDir,
        "INSERT INTO emergency_escalations (
            journey_id, user_id, escalation_type, reason, latitude, longitude, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        "ssssdds",
        array($escJourneyId, $userPayload['user_id'], $alertType, $escReason, $latitude, $longitude, "TRIGGERED")
    );

    json_reply(['success' => true, 'escalation' => $newEscalation], 201);
}

// =========================================================
// 7. INCIDENT REPORTS BLOCK (incident_reports)
// =========================================================
if ($path === '/incidents/reports' || $path === '/incidents') {
    $incFile = $dataDir . '/incident_reports.json';
    $incidentReports = read_json_file($incFile, []);

    if ($method === 'GET') {
        json_reply(['success' => true, 'incidents' => $incidentReports]);
    }

    if ($method === 'POST') {
        $title = trim((string)($data['title'] ?? 'Incident'));
        $description = trim((string)($data['description'] ?? ''));
        $latitude = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : 0.0);
        $longitude = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : 0.0);

        $newIncident = [
            'id' => count($incidentReports) + 1,
            'user_id' => $userPayload['user_id'],
            'title' => $title,
            'description' => $description,
            'latitude' => $latitude,
            'longitude' => $longitude,
            'created_at' => time()
        ];
        $incidentReports[] = $newIncident;
        write_json_file($incFile, $incidentReports);

        $incJourneyId = !empty($data['journeyId'])
            ? trim((string)$data['journeyId'])
            : (!empty($data['journey_id']) ? trim((string)$data['journey_id']) : '');
        $incType = !empty($data['incidentType'])
            ? trim((string)$data['incidentType'])
            : (!empty($data['type']) ? trim((string)$data['type']) : $title);
        $incSeverity = !empty($data['severity'])
            ? strtoupper(trim((string)$data['severity']))
            : 'MEDIUM';

        save_to_mysql(
            $baseDir,
            "INSERT INTO incident_reports (
                user_id, journey_id, incident_type, description, latitude, longitude, severity, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            "ssssddss",
            array($userPayload['user_id'], $incJourneyId, $incType, $description, $latitude, $longitude, $incSeverity, "REPORTED")
        );

        json_reply(['success' => true, 'incident' => $newIncident], 201);
    }
}

// =========================================================
// 8. NOTIFICATIONS BLOCK (notifications)
// =========================================================
if ($path === '/notifications') {
    $notifFile = $dataDir . '/notifications_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
    $notifications = read_json_file($notifFile, []);

    if ($method === 'GET') {
        json_reply(['success' => true, 'notifications' => $notifications]);
    }

    if ($method === 'POST') {
        $notifTitle = !empty($incomingName)
            ? $incomingName
            : (!empty($data['title']) ? trim((string)$data['title']) : 'Notification');
        $notifMsg = !empty($data['message'])
            ? trim((string)$data['message'])
            : (!empty($data['body']) ? trim((string)$data['body']) : '');
        $notifType = !empty($data['type'])
            ? trim((string)$data['type'])
            : 'GENERAL';
        $isRead = !empty($data['isRead']) ? 1 : (!empty($data['is_read']) ? 1 : 0);
        $notifCreatedAtMs = (int)(microtime(true) * 1000);

        $newNotif = [
            'id' => count($notifications) + 1,
            'user_id' => $userPayload['user_id'],
            'title' => $notifTitle,
            'message' => $notifMsg,
            'type' => $notifType,
            'is_read' => $isRead,
            'created_at_ms' => $notifCreatedAtMs
        ];
        $notifications[] = $newNotif;
        write_json_file($notifFile, $notifications);

        save_to_mysql(
            $baseDir,
            "INSERT INTO notifications (
                user_id, title, message, type, is_read, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?)",
            "ssssii",
            array($userPayload['user_id'], $notifTitle, $notifMsg, $notifType, $isRead, $notifCreatedAtMs)
        );

        json_reply(['success' => true, 'notification' => $newNotif], 201);
    }
}

// =========================================================
// DASHBOARD / COMMON GET ENDPOINTS (PREVENT HOME 404)
// =========================================================
if ($method === 'GET') {
    if (
        $path === '/contacts' ||
        $path === '/trusted-contacts' ||
        $path === '/contacts/list' ||
        $path === '/trusted-contacts/list'
    ) {
        $contactsFile = $dataDir . '/contacts_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
        $contacts = read_json_file($contactsFile, []);
        json_reply(['success' => true, 'contacts' => $contacts, 'data' => $contacts]);
    }

    if (
        $path === '/journeys' ||
        $path === '/journeys/active' ||
        $path === '/journey/active' ||
        $path === '/journeys/history'
    ) {
        $journeysFile = $dataDir . '/journeys_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
        $journeys = read_json_file($journeysFile, []);
        $activeJourney = null;
        foreach ($journeys as $j) {
            if (isset($j['status']) && strtoupper((string)$j['status']) === 'ACTIVE') {
                $activeJourney = $j;
            }
        }
        json_reply([
            'success' => true,
            'journeys' => $journeys,
            'activeJourney' => $activeJourney,
            'journey' => $activeJourney,
            'data' => $journeys
        ]);
    }

    if (
        $path === '/notifications' ||
        $path === '/notifications/unread-count' ||
        $path === '/activity'
    ) {
        $notifFile = $dataDir . '/notifications_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
        $notifications = read_json_file($notifFile, []);
        json_reply([
            'success' => true,
            'notifications' => $notifications,
            'unreadCount' => 0,
            'unread_count' => 0,
            'data' => $notifications
        ]);
    }

    if (
        $path === '/profile' ||
        $path === '/me' ||
        $path === '/user/profile' ||
        $path === '/auth/me'
    ) {
        json_reply([
            'success' => true,
            'user' => $userPayload,
            'data' => $userPayload
        ]);
    }
}

// =========================================================
// USERS / AUTH EXTRA ENDPOINTS (/users/me & /auth/logout)
// =========================================================
if ($method === 'GET' && ($path === '/users/me' || $path === '/auth/me')) {
    $currentUser = array_merge($userPayload, array(
        'id' => $userPayload['user_id'],
        'userId' => $userPayload['user_id'],
        'fullName' => $userPayload['name'],
        'isVerified' => true,
        'is_verified' => true,
        'phoneVerified' => true,
        'phone_verified' => true,
        'otpVerified' => true,
        'otp_verified' => true
    ));
    json_reply(array(
        'success' => true,
        'user' => $currentUser,
        'data' => $currentUser
    ));
}

if ($method === 'POST' && ($path === '/auth/logout' || $path === '/logout')) {
    json_reply(array(
        'success' => true,
        'message' => 'Logged out successfully'
    ));
}

// =========================================================
// EXTRA ROUTES: PUT /contacts/{id}, GET /sos/active, POST /journeys/{id}/checkins
// =========================================================
if ($method === 'PUT' && preg_match('#^/contacts/([^/]+)$#', $path, $m)) {
    $targetId = $m[1];
    $safeUid = preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']);
    $contactsFile = $dataDir . '/contacts_' . $safeUid . '.json';
    $contacts = read_json_file($contactsFile, []);
    $updatedContact = null;

    foreach ($contacts as &$c) {
        if ((string)($c['id'] ?? '') === (string)$targetId) {
            if (isset($data['name'])) $c['name'] = trim((string)$data['name']);
            if (isset($data['phone']) || isset($data['mobile'])) {
                $c['phone'] = trim((string)($data['phone'] ?? $data['mobile']));
            }
            if (isset($data['email'])) $c['email'] = trim((string)$data['email']);
            if (isset($data['relation']) || isset($data['relationship'])) {
                $rel = trim((string)($data['relation'] ?? $data['relationship']));
                $c['relation'] = $rel;
                $c['relationship'] = $rel;
            }
            if (isset($data['priority']) || isset($data['isPrimary']) || isset($data['is_primary'])) {
                $prio = isset($data['priority']) ? (int)$data['priority'] : (!empty($data['isPrimary']) || !empty($data['is_primary']) ? 1 : 0);
                $c['is_primary'] = ($prio === 1) ? 1 : 0;
                $c['isPrimary'] = ($prio === 1);
            }
            $updatedContact = $c;
            break;
        }
    }
    unset($c);

    write_json_file($contactsFile, $contacts);

    if ($updatedContact) {
        save_to_mysql(
            $baseDir,
            "UPDATE cached_contacts SET name = ?, phone = ?, email = ?, relation = ?, is_primary = ? WHERE user_id = ? AND phone = ?",
            "ssssiss",
            array(
                $updatedContact['name'] ?? '',
                $updatedContact['phone'] ?? '',
                $updatedContact['email'] ?? '',
                $updatedContact['relation'] ?? 'Trusted',
                (int)($updatedContact['is_primary'] ?? 0),
                $userPayload['user_id'],
                $updatedContact['phone'] ?? ''
            )
        );
    }

    json_reply([
        'success' => true,
        'message' => 'Contact updated',
        'contact' => $updatedContact,
        'contacts' => $contacts,
        'data' => $updatedContact
    ]);
}

if ($method === 'GET' && $path === '/sos/active') {
    $escFile = $dataDir . '/escalations.json';
    $escalations = read_json_file($escFile, []);
    $activeSos = null;
    foreach (array_reverse($escalations) as $e) {
        if (($e['user_id'] ?? '') === $userPayload['user_id']) {
            $activeSos = $e;
            break;
        }
    }
    json_reply([
        'success' => true,
        'active' => false,
        'activeSos' => null,
        'sos' => $activeSos,
        'data' => null
    ]);
}

if ($method === 'POST' && preg_match('#^/journeys/([^/]+)/checkins$#', $path, $m)) {
    $journeyRef = $m[1];
    $checkinAtMs = (int)(microtime(true) * 1000);
    $note = trim((string)($data['note'] ?? $data['message'] ?? 'I Am Safe'));
    $lat = isset($data['latitude']) ? (float)$data['latitude'] : (isset($data['lat']) ? (float)$data['lat'] : 0.0);
    $lng = isset($data['longitude']) ? (float)$data['longitude'] : (isset($data['lng']) ? (float)$data['lng'] : 0.0);

    $checkinsFile = $dataDir . '/checkins_' . preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']) . '.json';
    $checkins = read_json_file($checkinsFile, []);
    $entry = [
        'id' => count($checkins) + 1,
        'journey_id' => $journeyRef,
        'user_id' => $userPayload['user_id'],
        'note' => $note,
        'latitude' => $lat,
        'longitude' => $lng,
        'checked_in_at' => $checkinAtMs
    ];
    $checkins[] = $entry;
    write_json_file($checkinsFile, $checkins);

    json_reply([
        'success' => true,
        'message' => 'Check-in recorded',
        'checkin' => $entry,
        'data' => $entry
    ], 201);
}

// =========================================================
// JOURNEY UPDATE & COMPLETE ROUTES
// =========================================================
if ($method === 'PUT' && preg_match('#^/journeys/([^/]+)$#', $path, $m)) {
    $journeyId = $m[1];
    $safeUid = preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']);
    $journeysFile = $dataDir . '/journeys_' . $safeUid . '.json';
    $journeys = read_json_file($journeysFile, []);
    $updatedJourney = null;

    foreach ($journeys as &$j) {
        if ((string)($j['id'] ?? '') === (string)$journeyId) {
            if (isset($data['destination'])) $j['destination_name'] = trim((string)$data['destination']);
            if (isset($data['destinationName'])) $j['destination_name'] = trim((string)$data['destinationName']);
            if (isset($data['destination_name'])) $j['destination_name'] = trim((string)$data['destination_name']);
            if (isset($data['transportMode'])) $j['transport_mode'] = trim((string)$data['transportMode']);
            if (isset($data['transport_mode'])) $j['transport_mode'] = trim((string)$data['transport_mode']);
            if (isset($data['status'])) $j['status'] = strtoupper(trim((string)$data['status']));
            $j['updated_at'] = time();
            $updatedJourney = $j;
            break;
        }
    }
    unset($j);

    write_json_file($journeysFile, $journeys);

    if ($updatedJourney) {
        save_to_mysql(
            $baseDir,
            "UPDATE cached_journeys SET destination_name = ?, transport_mode = ?, status = ? WHERE user_id = ?",
            "ssss",
            array(
                $updatedJourney['destination_name'] ?? 'Destination',
                $updatedJourney['transport_mode'] ?? 'WALK',
                $updatedJourney['status'] ?? 'ACTIVE',
                $userPayload['user_id']
            )
        );
    }

    json_reply([
        'success' => true,
        'message' => 'Journey updated',
        'journey' => $updatedJourney,
        'activeJourney' => $updatedJourney,
        'data' => $updatedJourney
    ]);
}

if ($method === 'POST' && preg_match('#^/journeys/([^/]+)/complete$#', $path, $m)) {
    $journeyId = $m[1];
    $safeUid = preg_replace('/[^a-zA-Z0-9_]/', '', $userPayload['user_id']);
    $journeysFile = $dataDir . '/journeys_' . $safeUid . '.json';
    $journeys = read_json_file($journeysFile, []);
    $completedJourney = null;

    foreach ($journeys as &$j) {
        if ((string)($j['id'] ?? '') === (string)$journeyId) {
            $j['status'] = 'COMPLETED';
            $j['completed_at'] = time();
            $completedJourney = $j;
            break;
        }
    }
    unset($j);

    write_json_file($journeysFile, $journeys);

    $nowMs = (int)(microtime(true) * 1000);
    save_to_mysql(
        $baseDir,
        "UPDATE journeys SET status = ?, completed_at = ? WHERE user_id = ? AND status = 'ACTIVE'",
        "sis",
        array("COMPLETED", $nowMs, $userPayload['user_id'])
    );

    save_to_mysql(
        $baseDir,
        "UPDATE cached_journeys SET status = ? WHERE user_id = ? AND status = 'ACTIVE'",
        "ss",
        array("COMPLETED", $userPayload['user_id'])
    );

    json_reply([
        'success' => true,
        'message' => 'Journey completed',
        'journey' => $completedJourney,
        'activeJourney' => null,
        'data' => $completedJourney
    ]);
}

$errInfo = [
    'success' => false,
    'message' => 'Endpoint not found: ' . $method . ' ' . $path,
    'path' => $path,
    'method' => $method
];
@file_put_contents($baseDir . '/missing_paths.log', date("c") . " " . json_encode($errInfo) . "\n", FILE_APPEND);
json_reply($errInfo, 404);