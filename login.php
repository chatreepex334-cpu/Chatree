<?php
require_once __DIR__ . "/configs/auth.php";

$error = "";
$registered = isset($_GET["registered"]);

if (($_SERVER["REQUEST_METHOD"] ?? "") === "POST") {
    if (!valid_csrf_token($_POST["csrf_token"] ?? null)) {
        http_response_code(400);
        $error = "เซสชันหมดอายุหรือคำขอไม่ถูกต้อง กรุณาลองใหม่อีกครั้ง";
    } else {
        $emailInput = $_POST["email"] ?? "";
        $password = $_POST["password"] ?? "";

        if (!is_string($emailInput) || !is_string($password)) {
            $error = "อีเมลหรือรหัสผ่านไม่ถูกต้อง";
        } else {
            $email = strtolower(trim($emailInput));

            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254 || strlen($password) > 255) {
                $error = "อีเมลหรือรหัสผ่านไม่ถูกต้อง";
            } else {
                require __DIR__ . "/configs/db.php";

                try {
                    $statement = $conn->prepare(
                        "SELECT id, name, password FROM users WHERE email = :email LIMIT 1"
                    );
                    $statement->execute(["email" => $email]);
                    $user = $statement->fetch();

                    if (!$user || !password_verify($password, $user["password"])) {
                        $error = "อีเมลหรือรหัสผ่านไม่ถูกต้อง";
                    } else {
                        session_regenerate_id(true);
                        $_SESSION["user_id"] = $user["id"];
                        $_SESSION["user_name"] = $user["name"];
                        unset($_SESSION["csrf_token"]);

                        header("Location: Index.php");
                        exit;
                    }
                } catch (PDOException $e) {
                    error_log("User login failed: " . $e->getMessage());
                    http_response_code(500);
                    $error = "ไม่สามารถเข้าสู่ระบบได้ในขณะนี้ กรุณาลองใหม่อีกครั้ง";
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>เข้าสู่ระบบ | NovaCore</title>
    <meta name="description" content="เข้าสู่ระบบเพื่อใช้งานแดชบอร์ดบริการไอทีของ NovaCore">
    <link rel="stylesheet" href="css/style.css">
</head>
<body class="auth-body">
    <div class="auth-shell">
        <div class="auth-visual">
            <span class="tag">เข้าสู่ระบบอย่างปลอดภัย</span>
            <h2>ยินดีต้อนรับกลับสู่แดชบอร์ดไอที</h2>
            <p>จัดการบริการ ตรวจสอบระบบ และเชื่อมต่อกับพันธมิตรด้านเทคโนโลยีที่คุณไว้วางใจ</p>

            <ul class="auth-features">
                <li>เฝ้าระวังระบบตลอด 24 ชั่วโมง</li>
                <li>การปกป้องข้อมูลและการแจ้งเตือนความปลอดภัย</li>
                <li>ขอรับความช่วยเหลือและบริการได้อย่างรวดเร็ว</li>
            </ul>
        </div>

        <div class="auth-form-panel">
            <div class="auth-card">
                <a href="Index.php" class="brand" aria-label="หน้าแรก NovaCore">
                    <img class="brand-mark" src="img/bed7bb59-7eed-4c37-be98-50acf10323f7.png" alt="">
                    <span>NovaCore</span>
                </a>

                <div class="auth-header">
                    <h1>เข้าสู่ระบบ</h1>
                    <p>เข้าใช้งานบัญชีของคุณ</p>
                </div>

                <?php if ($registered): ?>
                    <p class="auth-message auth-message-success" role="status">สมัครสมาชิกสำเร็จ กรุณาเข้าสู่ระบบ</p>
                <?php endif; ?>
                <?php if ($error !== ""): ?>
                    <p class="auth-message auth-message-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?></p>
                <?php endif; ?>

                <form class="auth-form" method="post" action="login.php">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, "UTF-8") ?>">
                    <div class="field">
                        <label for="email">อีเมล</label>
                        <input id="email" name="email" type="email" maxlength="254" autocomplete="email" placeholder="you@example.com" required>
                    </div>

                    <div class="field">
                        <label for="password">รหัสผ่าน</label>
                        <input id="password" name="password" type="password" autocomplete="current-password" placeholder="กรอกรหัสผ่าน" required>
                    </div>

                    <button type="submit" class="btn btn-primary auth-submit">เข้าสู่ระบบ</button>
                </form>

                <p class="auth-footer">
                    ยังไม่มีบัญชีใช่ไหม? <a href="register.php">สมัครสมาชิก</a>
                </p>
            </div>
        </div>
    </div>
</body>
</html>
