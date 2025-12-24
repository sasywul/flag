<?php
$DB_HOST = getenv("DB_HOST");
$DB_NAME = getenv("DB_NAME");
$DB_USER = getenv("DB_USER");
$DB_PASS = getenv("DB_PASS");

$BOT_TOKEN = getenv("TELEGRAM_BOT_TOKEN");
$CHAT_ID = getenv("TELEGRAM_CHAT_ID");


// Domain yang diizinkan mengakses API ini (Whitelist)
// Ganti dengan domain production Anda nanti
$ALLOWED_ORIGINS = [
    "http://localhost",
    "http://127.0.0.1",
    "https://your-production-domain.com"
];

// Batas Request (Rate Limit)
$RATE_LIMIT_WINDOW = 60; // 60 detik
$RATE_LIMIT_MAX = 20; // Maksimal 20 request per IP per menit

// 2. SECURITY HEADERS
// -------------------------------------------------------------
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("Content-Type: application/json; charset=UTF-8");

// 3. CORS HANDLING
// -------------------------------------------------------------
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $ALLOWED_ORIGINS)) {
    header("Access-Control-Allow-Origin: $origin");
    header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type");
} else {
    // Fallback untuk development, matikan baris ini di production ketat
    header("Access-Control-Allow-Origin: *");
}

// Preflight Check
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// 4. RATE LIMITING (IP BASED FILE LOCKING)
// -------------------------------------------------------------
$ip = $_SERVER['REMOTE_ADDR'];
$limitFile = sys_get_temp_dir() . '/flag_limit_' . md5($ip) . '.json';

$fp = fopen($limitFile, 'c+');
if ($fp && flock($fp, LOCK_EX)) {
    $stat = fstat($fp);
    $size = $stat['size'];
    $current_data = ($size > 0) ? json_decode(fread($fp, $size), true) : ['count' => 0, 'time' => time()];

    $now = time();
    if ($now - $current_data['time'] > $RATE_LIMIT_WINDOW) {
        $current_data = ['count' => 1, 'time' => $now];
    } else {
        $current_data['count']++;
    }

    if ($current_data['count'] > $RATE_LIMIT_MAX) {
        flock($fp, LOCK_UN);
        fclose($fp);
        http_response_code(429);
        die(json_encode(["status" => "error", "message" => "Too many requests. Please wait."]));
    }

    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, json_encode($current_data));
    flock($fp, LOCK_UN);
}
if ($fp)
    fclose($fp);

// 5. DB CONNECTION
// -------------------------------------------------------------
try {
    $pdo = new PDO(
        "mysql:host=$DB_HOST;dbname=$DB_NAME;charset=utf8mb4",
        $DB_USER,
        $DB_PASS,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT, // Silent error agar tidak bocor path di response
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        ]
    );
} catch (Exception $e) {
    http_response_code(500);
    die(json_encode(["status" => "error", "message" => "Database connection failed"]));
}

// 6. HELPER FUNCTIONS
// -------------------------------------------------------------
function cleanInput($data)
{
    // Hapus tag HTML agar tidak merusak format pesan Telegram / XSS
    return htmlspecialchars(strip_tags(trim($data)), ENT_QUOTES, 'UTF-8');
}

function sendTelegram($message)
{
    global $BOT_TOKEN, $CHAT_ID;
    if (empty($BOT_TOKEN) || empty($CHAT_ID))
        return;

    $url = "https://api.telegram.org/bot$BOT_TOKEN/sendMessage";
    $post_data = [
        'chat_id' => $CHAT_ID,
        'text' => $message,
        'parse_mode' => 'HTML'
    ];

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url);
    curl_setopt($ch, CURLOPT_POST, 1);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post_data));
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // Matikan jika SSL server bermasalah (Development)
    curl_setopt($ch, CURLOPT_TIMEOUT, 5);
    $result = curl_exec($ch);
    curl_close($ch);

    return $result;
}

// 7. REQUEST HANDLER
// -------------------------------------------------------------
$method = $_SERVER['REQUEST_METHOD'];
$input = json_decode(file_get_contents("php://input"), true);

// --- POST: SUBMIT HASIL QUIZ (NOTIF ONLY) ---
if ($method === "POST" && isset($input['action']) && $input['action'] === 'quiz_result') {

    // Sanitasi semua input
    $name = cleanInput($input['name'] ?? 'Anonim');
    $date = cleanInput($input['date'] ?? '-');
    $title = cleanInput($input['title'] ?? '-');
    $desc = cleanInput($input['desc'] ?? '-');
    $r = intval($input['scores']['red'] ?? 0);
    $g = intval($input['scores']['green'] ?? 0);
    $b = intval($input['scores']['beige'] ?? 0);

    $msg = "🧠 <b>HASIL QUIZ BARU</b>\n\n";
    $msg .= "👤 Nama: <b>$name</b>\n";
    $msg .= "📅 Tanggal: $date\n\n";
    $msg .= "📊 <b>SKOR</b>\n";
    $msg .= "🚩 Red: $r | 🌿 Green: $g | 😐 Beige: $b\n\n";
    $msg .= "🏁 <b>$title</b>\n";
    $msg .= "<i>$desc</i>";

    sendTelegram($msg);

    echo json_encode(["status" => "success"]);
    exit;
}

// --- POST: SUBMIT FLAG BARU (DB + NOTIF) ---
if ($method === "POST" && isset($input['text']) && isset($input['type'])) {

    // Sanitasi
    $text = cleanInput($input['text']);
    $type = cleanInput($input['type']);
    $category = cleanInput($input['category']);

    if (empty($text)) {
        http_response_code(400);
        die(json_encode(["status" => "error", "message" => "Text required"]));
    }

    try {
        // 1. Simpan ke Database
        $stmt = $pdo->prepare("INSERT INTO flags (text, type, category) VALUES (:text, :type, :category)");
        $stmt->execute([
            ':text' => $text,
            ':type' => $type,
            ':category' => $category
        ]);

        // 2. Kirim ke Telegram
        $msg = "📩 <b>FLAG BARU MASUK</b>\n\n";
        $msg .= "🚩 Tipe: <b>" . strtoupper($type) . "</b>\n";
        $msg .= "📂 Kategori: $category\n";
        $msg .= "📝 $text";

        sendTelegram($msg);

        echo json_encode(["status" => "success"]);
    } catch (Exception $e) {
        http_response_code(500);
        echo json_encode(["status" => "error", "message" => "Failed to save"]);
    }
    exit;
}

// --- GET: AMBIL DATA TERBARU ---
if ($method === "GET") {
    try {
        $stmt = $pdo->query("SELECT id, text, type, category, created_at AS timestamp FROM flags ORDER BY id DESC LIMIT 20");
        $data = $stmt->fetchAll();

        echo json_encode(["status" => "success", "data" => $data]);
    } catch (Exception $e) {
        http_response_code(500);
        echo json_encode(["status" => "error", "message" => "Failed to fetch"]);
    }
    exit;
}

// --- INVALID REQUEST ---
http_response_code(405);
echo json_encode(["status" => "error", "message" => "Method not allowed"]);
?>