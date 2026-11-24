<?php
require_once __DIR__ . "/configs/auth.php";

$error = "";

if (($_SERVER['REQUEST_METHOD'] ?? '') == 'POST') {
    // คำสั่งทำงาน
    if (!valid_csrf_token($_POST["csrf_token"] ?? null)) {
        http_response_code(400);
        $error = "เซสชันหมดอายุหรือคำขอไม่ถูกต้อง กรุณาลองใหม่อีกครั้ง";
    } else {
        $nameInput = $_POST["name"] ?? "";
        $emailInput = $_POST["email"] ?? "";
        $password = $_POST["password"] ?? "";
        $confirmPassword = $_POST["confirm_password"] ?? "";

        if (
            !is_string($nameInput)
            || !is_string($emailInput)
            || !is_string($password)
            || !is_string($confirmPassword)
        ) {
            $error = "กรุณากรอกข้อมูลให้ถูกต้อง";
        } else {
            $name = trim($nameInput);
            $email = strtolower(trim($emailInput));
            $nameLength = function_exists("mb_strlen") ? mb_strlen($name, "UTF-8") : strlen($name);

            if ($name === "" || $nameLength > 150) {
                $error = "กรุณากรอกชื่อ-นามสกุล (ไม่เกิน 150 ตัวอักษร)";
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
                $error = "กรุณากรอกอีเมลให้ถูกต้อง";
            } elseif (strlen($password) < 8 || strlen($password) > 255) {
                $error = "รหัสผ่านต้องมีความยาว 8–255 ตัวอักษร";
            } elseif ($password !== $confirmPassword) {
                $error = "รหัสผ่านและการยืนยันรหัสผ่านไม่ตรงกัน";
            } else {
                require __DIR__ . "/configs/db.php";

                try {
                    $statement = $conn->prepare(
                        "INSERT INTO users (name, email, password) VALUES (:name, :email, :password)"
                    );
                    $statement->execute([
                        "name" => $name,
                        "email" => $email,
                        "password" => password_hash($password, PASSWORD_DEFAULT),
                    ]);

                    header("Location: login.php?registered=1");
                    exit;
                } catch (PDOException $e) {
                    if ($e->getCode() === "23000") {
                        $error = "อีเมลนี้มีบัญชีอยู่แล้ว กรุณาใช้อีเมลอื่นหรือเข้าสู่ระบบ";
                    } else {
                        error_log("User registration failed: " . $e->getMessage());
                        http_response_code(500);
                        $error = "ไม่สามารถสมัครสมาชิกได้ในขณะนี้ กรุณาลองใหม่อีกครั้ง";
                    }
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
    <title>สมัครสมาชิก | NovaCore</title>
    <meta name="description" content="สร้างบัญชี NovaCore เพื่อรับบริการช่วยเหลือและจัดการบริการไอที">
    <link rel="stylesheet" href="css/style.css">
</head>
<body class="auth-body auth-register">
    <div class="auth-shell">
        <div class="auth-visual">
            <span class="tag">สร้างบัญชี</span>
            <h2>สร้างรากฐานดิจิทัลที่แข็งแกร่งยิ่งขึ้น</h2>
            <p>สมัครใช้ NovaCore เพื่อจัดการบริการ ปกป้องธุรกิจ และรับความช่วยเหลือด้านไอทีจากผู้เชี่ยวชาญเมื่อคุณต้องการ</p>

            <ul class="auth-features">
                <li>วางแผนเทคโนโลยีสำหรับธุรกิจ</li>
                <li>เริ่มใช้งานง่าย พร้อมบริการช่วยเหลือรวดเร็ว</li>
                <li>โซลูชันที่ให้ความสำคัญกับความปลอดภัย</li>
            </ul>
        </div>

        <div class="auth-form-panel">
            <div class="auth-card">
                <a href="Index.php" class="brand" aria-label="หน้าแรก NovaCore">
                    <img class="brand-mark" src="img/bed7bb59-7eed-4c37-be98-50acf10323f7.png" alt="">
                    <span>NovaCore</span>
                </a>

                <div class="auth-header">
                    <h1>สมัครสมาชิก</h1>
                    <p>สร้างบัญชีของคุณ</p>
                </div>

                <?php if ($error !== ""): ?>
                    <p class="auth-message auth-message-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?></p>
                <?php endif; ?>

                <form class="auth-form" method="post" action="register.php">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, "UTF-8") ?>">
                    <div class="field">
                        <label for="name">ชื่อ-นามสกุล</label>
                        <input id="name" name="name" type="text" maxlength="150" autocomplete="name" placeholder="กรอกชื่อ-นามสกุล" required>
                    </div>

                    <div class="field">
                        <label for="reg-email">อีเมล</label>
                        <input id="reg-email" name="email" type="email" maxlength="254" autocomplete="email" placeholder="you@example.com" required>
                    </div>

                    <div class="field">
                        <label for="reg-password">รหัสผ่าน</label>
                        <input id="reg-password" name="password" type="password" minlength="8" maxlength="255" autocomplete="new-password" placeholder="ตั้งรหัสผ่าน (อย่างน้อย 8 ตัวอักษร)" required>
                    </div>

                    <div class="field">
                        <label for="confirm-password">ยืนยันรหัสผ่าน</label>
                        <input id="confirm-password" name="confirm_password" type="password" minlength="8" maxlength="255" autocomplete="new-password" placeholder="กรอกรหัสผ่านอีกครั้ง" required>
                    </div>

                    <button type="submit" class="btn btn-primary auth-submit">สร้างบัญชี</button>
                </form>

                <p class="auth-footer">
                    มีบัญชีอยู่แล้วใช่ไหม? <a href="login.php">เข้าสู่ระบบ</a>
                </p>
            </div>
        </div>
    </div>
</body>
</html>
