package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	//"sync"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"gopkg.in/gomail.v2"
)


var moroccoTZ, _ = time.LoadLocation("Africa/Casablanca")

// ---------------- LOGGER ----------------

const (
	colorReset  = "\033[0m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
	colorPurple = "\033[35m"
	colorBlue   = "\033[34m"
	colorGray   = "\033[90m"
	colorCyan   = "\033[36m"
)

func timestamp() string {
	return time.Now().In(moroccoTZ).Format("2006-01-02 15:04:05")
}

func logEvent(event SecurityEvent, username, password string) {
	color := colorGreen
	label := "LOW   "
	level := "low"
	if event.InteractionLevel != nil {
		level = *event.InteractionLevel
	}

	switch level {
	case "medium":
		color = colorYellow
		label = "MEDIUM"
	case "high":
		color = colorRed
		label = "HIGH  "
	case "shell":
		color = colorPurple
		label = "SHELL "
	case "login_failed":
		color = colorGray
		label = "FAILED"
	}

	fmt.Printf("[%s] %sEVENT%s  %s%-6s%s │ %s%-6s%s │ %-15s │ %-18s │ %s:%s\n",
		timestamp(),
		colorCyan, colorReset,
		color, label, colorReset,
		colorBlue, strings.ToUpper(event.Vector), colorReset,
		event.SourceIP,
		event.SensorID,
		username, password,
	)
}

func logEmail(status, target string) {
	color := colorGreen
	if status == "FAILED" {
		color = colorRed
	}
	fmt.Printf("[%s] %sEMAIL%s  %s%-6s%s │ %s\n",
		timestamp(), colorCyan, colorReset, color, status, colorReset, target)
}

func logError(msg string) {
	fmt.Printf("[%s] %sERROR%s  %s\n", timestamp(), colorRed, colorReset, msg)
}

func logInfo(msg string) {
	fmt.Printf("[%s] %sINFO%s   %s\n", timestamp(), colorCyan, colorReset, msg)
}
// ---------------- MODELS ----------------

type Payload struct {
	UsernameAttempted *string  `json:"username_attempted"`
	PasswordAttempted *string  `json:"password_attempted"`
	CommandsExecuted  []string `json:"commands_executed"`
	FilesDropped      []string `json:"files_dropped"`
}

type SecurityEvent struct {
	EventID          uuid.UUID `json:"event_id" binding:"required"`
	Timestamp        time.Time `json:"timestamp" binding:"required"`
	SensorID         string    `json:"sensor_id" binding:"required"`
	SensorLocation   *string   `json:"sensor_location"`
	SourceIP         string    `json:"source_ip" binding:"required"`
	AttackerCountry  *string   `json:"attacker_country"`
	Vector           string    `json:"vector" binding:"required"`
	InteractionLevel *string   `json:"interaction_level"`
	Payload          *Payload  `json:"payload"`
}

// ---------------- APP ----------------

type App struct {
    db          *pgxpool.Pool
    //attackCache map[string][]SecurityEvent
    //cacheMu     sync.Mutex
}

// ---------------- EMAIL ----------------

func sendEmail(to, subject, message string) error {
	email := os.Getenv("EMAIL")
	password := os.Getenv("APP_PASSWORD")

	if email == "" || password == "" {
		return fmt.Errorf("EMAIL or APP_PASSWORD env vars not set")
	}

	m := gomail.NewMessage()
	m.SetHeader("From", email)
	m.SetHeader("To", to)
	m.SetHeader("Subject", subject)
	m.SetBody("text/html", message)

	d := gomail.NewDialer("smtp.gmail.com", 587, email, password)

	if err := d.DialAndSend(m); err != nil {
		return fmt.Errorf("failed to send email: %w", err)
	}

	return nil
}

func (a *App) sendEmailToAll(subject, message string) {
	rows, err := a.db.Query(context.Background(), "SELECT email FROM public.users")
	if err != nil {
		logError(fmt.Sprintf("query failed: %v", err))
		return
	}
	defer rows.Close()

	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			continue
		}
		if err := sendEmail(email, subject, message); err != nil {
			logEmail("FAILED", email)
		} else {
			logEmail("SENT", email)
		}
	}
}

// ---------------- EMAIL TEMPLATE ----------------

func formatCommands(commands []string) string {
    if len(commands) == 0 {
        return "None detected"
    }
    result := ""
    for i, cmd := range commands {
        result += fmt.Sprintf("%d. %s", i+1, cmd)
        if i < len(commands)-1 {
            result += " | "
        }
    }
    return result
}

func formatFiles(files []string) string {
    if len(files) == 0 {
        return "None detected"
    }
    return strings.Join(files, " | ")
}

func buildEmailMessage(event SecurityEvent) string {
	username := "N/A"
	password := "N/A"
	commands := "None detected"
	files := "None detected"
	country := "Unknown"
	location := "Unknown"
	interactionLevel := "low"
	interactionColor := "#28a745"
	interactionLabel := "LOW THREAT"

	if event.Payload != nil {
		if event.Payload.UsernameAttempted != nil {
			username = *event.Payload.UsernameAttempted
		}
		if event.Payload.PasswordAttempted != nil {
			password = *event.Payload.PasswordAttempted
		}
		if len(event.Payload.CommandsExecuted) > 0 {
		    commands = formatCommands(event.Payload.CommandsExecuted)
		}
		if len(event.Payload.FilesDropped) > 0 {
		    files = formatFiles(event.Payload.FilesDropped)
		}
	}
	if event.AttackerCountry != nil {
		country = *event.AttackerCountry
	}
	if event.SensorLocation != nil {
		location = *event.SensorLocation
	}
	if event.InteractionLevel != nil {
		interactionLevel = *event.InteractionLevel
	}
	if interactionLevel == "high" {
	    interactionColor = "#dc3545"
	    interactionLabel = "HIGH THREAT"
	} else if interactionLevel == "medium" {
	    interactionColor = "#f59e0b"
	    interactionLabel = "MEDIUM THREAT"
	} else if interactionLevel == "shell" {
	    interactionColor = "#7c3aed"
	    interactionLabel = "SHELL ACCESS"
	} else {
	    interactionColor = "#28a745"
	    interactionLabel = "LOW THREAT"
	}

	vectorIcon := "🌐"
	if strings.ToLower(event.Vector) == "ssh" {
		vectorIcon = "🔒"
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cerberus Alert</title>
</head>
<body style="margin:0;padding:0;background-color:#0a0e1a;font-family:'Segoe UI',Arial,sans-serif;">

<table width="100%%" cellpadding="0" cellspacing="0" style="background-color:#0a0e1a;padding:40px 20px;">
<tr><td align="center">

<table width="620" cellpadding="0" cellspacing="0" style="background-color:#111827;border-radius:16px;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,0.5);">

  <tr>
    <td style="background:linear-gradient(135deg,#1a1f35 0%%,#0d1117 50%%,#1a0a0a 100%%;padding:0;">
      <table width="100%%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="padding:30px 40px 20px;">
            <table cellpadding="0" cellspacing="0">
              <tr>
                <td style="background:linear-gradient(135deg,#ef4444,#dc2626);border-radius:12px;padding:10px 14px;font-size:22px;line-height:1;">
                  🛡️
                </td>
                <td style="padding-left:14px;">
                  <div style="color:#ffffff;font-size:20px;font-weight:700;letter-spacing:1px;">CERBERUS</div>
                  <div style="color:#6b7280;font-size:12px;letter-spacing:2px;margin-top:2px;">SECURITY MONITORING SYSTEM</div>
                </td>
              </tr>
            </table>
          </td>
          <td align="right" style="padding:30px 40px 20px;">
            <span style="background-color:%s;color:#ffffff;font-size:11px;font-weight:700;letter-spacing:2px;padding:6px 14px;border-radius:20px;">
              %s
            </span>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <tr>
    <td style="background:linear-gradient(135deg,#7f1d1d,#991b1b);padding:20px 40px;">
      <table cellpadding="0" cellspacing="0">
        <tr>
          <td style="font-size:28px;padding-right:16px;">%s</td>
          <td>
            <div style="color:#fecaca;font-size:11px;font-weight:600;letter-spacing:3px;margin-bottom:4px;">SECURITY ALERT DETECTED</div>
            <div style="color:#ffffff;font-size:22px;font-weight:800;">Intrusion Attempt — %s Protocol</div>
            <div style="color:#fca5a5;font-size:13px;margin-top:4px;">%s</div>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <tr>
    <td style="padding:32px 40px;">

      <table width="100%%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;">
        <tr>
          <td width="33%%" style="padding-right:8px;">
            <table width="100%%" cellpadding="0" cellspacing="0" style="background:#1f2937;border-radius:12px;border:1px solid #374151;">
              <tr><td style="padding:18px;text-align:center;">
                <div style="font-size:24px;margin-bottom:8px;">🌍</div>
                <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">ATTACKER ORIGIN</div>
                <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
              </td></tr>
            </table>
          </td>
          <td width="33%%" style="padding:0 4px;">
            <table width="100%%" cellpadding="0" cellspacing="0" style="background:#1f2937;border-radius:12px;border:1px solid #374151;">
              <tr><td style="padding:18px;text-align:center;">
                <div style="font-size:24px;margin-bottom:8px;">📡</div>
                <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">SENSOR ID</div>
                <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
              </td></tr>
            </table>
          </td>
          <td width="33%%" style="padding-left:8px;">
            <table width="100%%" cellpadding="0" cellspacing="0" style="background:#1f2937;border-radius:12px;border:1px solid #374151;">
              <tr><td style="padding:18px;text-align:center;">
                <div style="font-size:24px;margin-bottom:8px;">📍</div>
		<div style="color:#9ca3af;font-size:10px;letter-spacing:1px;margin-bottom:6px;white-space:nowrap;">HONEYPOT LOCATION</div>
                <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
              </td></tr>
            </table>
          </td>
        </tr>
      </table>

      <div style="color:#f9fafb;font-size:13px;font-weight:700;letter-spacing:2px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #1f2937;">
        🎯 ATTACKER INFORMATION
      </div>
      <table width="100%%" cellpadding="0" cellspacing="0" style="background:#1f2937;border-radius:12px;margin-bottom:24px;overflow:hidden;">
        <tr style="border-bottom:1px solid #374151;">
          <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;width:40%%;">SOURCE IP</td>
          <td style="padding:14px 20px;">
            <span style="background:#ef444420;color:#f87171;font-family:monospace;font-size:14px;font-weight:700;padding:4px 10px;border-radius:6px;border:1px solid #ef444440;">
              %s
            </span>
          </td>
        </tr>
        <tr style="border-bottom:1px solid #374151;">
          <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">USERNAME ATTEMPTED</td>
          <td style="padding:14px 20px;">
            <span style="background:#3b82f620;color:#60a5fa;font-family:monospace;font-size:14px;padding:4px 10px;border-radius:6px;border:1px solid #3b82f640;">
              %s
            </span>
          </td>
        </tr>
        <tr style="border-bottom:1px solid #374151;">
          <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">PASSWORD ATTEMPTED</td>
          <td style="padding:14px 20px;">
            <span style="background:#f59e0b20;color:#fbbf24;font-family:monospace;font-size:14px;padding:4px 10px;border-radius:6px;border:1px solid #f59e0b40;">
              %s
            </span>
          </td>
        </tr>
        <tr style="border-bottom:1px solid #374151;">
          <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">COMMANDS EXECUTED</td>
          <td style="padding:14px 20px;color:#d1d5db;font-size:13px;">%s</td>
        </tr>
        <tr>
          <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">FILES DROPPED</td>
          <td style="padding:14px 20px;color:#d1d5db;font-size:13px;">%s</td>
        </tr>
      </table>

      <table width="100%%" cellpadding="0" cellspacing="0" style="background:#1f2937;border-radius:12px;margin-bottom:24px;">
        <tr>
          <td style="padding:16px 20px;">
            <table cellpadding="0" cellspacing="0">
              <tr>
                <td style="color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;padding-right:16px;">⏰ TIMESTAMP</td>
                <td style="color:#a78bfa;font-family:monospace;font-size:13px;">%s</td>
              </tr>
            </table>
          </td>
        </tr>
      </table>

      <table width="100%%" cellpadding="0" cellspacing="0" style="background:linear-gradient(135deg,#7c3aed20,#4f46e520);border:1px solid #7c3aed40;border-radius:12px;margin-bottom:28px;">
        <tr>
          <td style="padding:20px 24px;">
            <div style="color:#a78bfa;font-size:12px;font-weight:700;letter-spacing:2px;margin-bottom:8px;">⚡ RECOMMENDED ACTIONS</div>
            <div style="color:#c4b5fd;font-size:13px;line-height:1.8;">
              • Verify if source IP <span style="color:#f87171;font-family:monospace;">%s</span> is known or authorized<br>
              • Check firewall rules and consider blocking this IP<br>
              • Review authentication logs for additional attempts<br>
              • Escalate if pattern continues or interaction level is HIGH
            </div>
          </td>
        </tr>
      </table>

    </td>
  </tr>

  <tr>
    <td style="background:#0d1117;padding:20px 40px;border-top:1px solid #1f2937;">
      <table width="100%%" cellpadding="0" cellspacing="0">
        <tr>
          <td>
            <div style="color:#374151;font-size:11px;">
              🛡️ <span style="color:#6b7280;">Cerberus</span> — Automated Security Alert
            </div>
            <div style="color:#374151;font-size:10px;margin-top:4px;">
              This is an automated message. Do not reply to this email.
            </div>
          </td>
          <td align="right">
            <div style="color:#374151;font-size:10px;font-family:monospace;">
              CERBERUS-v1.0
            </div>
          </td>
        </tr>
      </table>
    </td>
  </tr>

</table>

</td></tr>
</table>

</body>
</html>`,
		interactionColor,
		interactionLabel,
		vectorIcon,
		strings.ToUpper(event.Vector),
		event.Timestamp.In(moroccoTZ).Format("Monday, January 02 2006 — 15:04:05 -07:00"),
		country,
		event.SensorID,
		location,
		event.SourceIP,
		username,
		password,
		commands,
		files,
		event.Timestamp.In(moroccoTZ).Format("Mon, 02 Jan 2006 15:04:05 -0700"),
		event.SourceIP,
	)
}

func buildEmailSubject(event SecurityEvent) string {
	interactionLevel := "low"
	if event.InteractionLevel != nil {
		interactionLevel = *event.InteractionLevel
	}

	protocol := strings.ToUpper(event.Vector)
	sensorType := "Low Interaction"
	if strings.Contains(strings.ToLower(event.SensorID), "cowrie") {
		sensorType = "High Interaction"
	}

	severity := "Security Alert"
	if interactionLevel == "high" {
		severity = "Critical Security Alert"
	}

	return fmt.Sprintf("Cerberus %s — %s Brute Force Blocked [%s] (%s)",
		severity, protocol, sensorType, event.SourceIP)
}

func buildLoginAlertEmail(event SecurityEvent) string {
    username := "N/A"
    password := "N/A"
    country := "Unknown"
    location := "Unknown"

    if event.Payload != nil {
        if event.Payload.UsernameAttempted != nil {
            username = *event.Payload.UsernameAttempted
        }
        if event.Payload.PasswordAttempted != nil {
            password = *event.Payload.PasswordAttempted
        }
    }
    if event.AttackerCountry != nil {
        country = *event.AttackerCountry
    }
    if event.SensorLocation != nil {
        location = *event.SensorLocation
    }

    return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#0a0e1a;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%%" cellpadding="0" cellspacing="0" style="background-color:#0a0e1a;padding:40px 20px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="background-color:#111827;border-radius:16px;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,0.5);">

  <tr>
    <td style="background:linear-gradient(135deg,#1a1f35,#0d1117,#1a0a0a);padding:0;">
      <table width="100%%" cellpadding="0" cellspacing="0"><tr>
        <td style="padding:30px 40px 20px;">
          <table cellpadding="0" cellspacing="0"><tr>
            <td style="background:linear-gradient(135deg,#ef4444,#dc2626);border-radius:12px;padding:10px 14px;font-size:22px;">🛡️</td>
            <td style="padding-left:14px;">
              <div style="color:#fff;font-size:20px;font-weight:700;letter-spacing:1px;">CERBERUS</div>
              <div style="color:#6b7280;font-size:12px;letter-spacing:2px;margin-top:2px;">SECURITY MONITORING SYSTEM</div>
            </td>
          </tr></table>
        </td>
        <td align="right" style="padding:30px 40px 20px;">
          <span style="background-color:#f59e0b;color:#fff;font-size:11px;font-weight:700;letter-spacing:2px;padding:6px 14px;border-radius:20px;">SHELL ACCESS</span>
        </td>
      </tr></table>
    </td>
  </tr>

  <tr>
    <td style="background:linear-gradient(135deg,#78350e,#92400e);padding:20px 40px;">
      <table cellpadding="0" cellspacing="0"><tr>
        <td style="font-size:28px;padding-right:16px;">🔓</td>
        <td>
          <div style="color:#fde68a;font-size:11px;font-weight:600;letter-spacing:3px;margin-bottom:4px;">SHELL ACCESS GRANTED</div>
          <div style="color:#fff;font-size:22px;font-weight:800;">Attacker Is Inside Your System</div>
          <div style="color:#fcd34d;font-size:13px;margin-top:4px;">%s</div>
        </td>
      </tr></table>
    </td>
  </tr>

  <tr><td style="padding:32px 40px;">

    <table width="100%%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;"><tr>
      <td width="33%%" style="padding-right:8px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">🌍</div>
          <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">ATTACKER ORIGIN</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
      <td width="33%%" style="padding:0 4px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">📡</div>
          <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">SENSOR ID</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
      <td width="33%%" style="padding-left:8px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">📍</div>
	  <div style="color:#9ca3af;font-size:10px;letter-spacing:1px;margin-bottom:6px;white-space:nowrap;">HONEYPOT LOCATION</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
    </tr></table>

    <div style="color:#f9fafb;font-size:13px;font-weight:700;letter-spacing:2px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #1f2937;">
      🔑 CREDENTIALS USED TO ENTER
    </div>
    <table width="100%%" style="background:#1f2937;border-radius:12px;margin-bottom:24px;overflow:hidden;">
      <tr style="border-bottom:1px solid #374151;">
        <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;width:40%%;">SOURCE IP</td>
        <td style="padding:14px 20px;"><span style="background:#ef444420;color:#f87171;font-family:monospace;font-size:14px;font-weight:700;padding:4px 10px;border-radius:6px;border:1px solid #ef444440;">%s</span></td>
      </tr>
      <tr style="border-bottom:1px solid #374151;">
        <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">USERNAME</td>
        <td style="padding:14px 20px;"><span style="background:#3b82f620;color:#60a5fa;font-family:monospace;font-size:14px;padding:4px 10px;border-radius:6px;border:1px solid #3b82f640;">%s</span></td>
      </tr>
      <tr>
        <td style="padding:14px 20px;color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;">PASSWORD</td>
        <td style="padding:14px 20px;"><span style="background:#f59e0b20;color:#fbbf24;font-family:monospace;font-size:14px;padding:4px 10px;border-radius:6px;border:1px solid #f59e0b40;">%s</span></td>
      </tr>
    </table>

    <table width="100%%" style="background:linear-gradient(135deg,#78350f20,#92400e20);border:1px solid #f59e0b40;border-radius:12px;margin-bottom:24px;">
      <tr><td style="padding:20px 24px;">
        <div style="color:#fbbf24;font-size:12px;font-weight:700;letter-spacing:2px;margin-bottom:8px;">ACTION REQUIRED</div>
        <div style="color:#fde68a;font-size:13px;line-height:1.8;">
          Attacker authenticated successfully and now has an active shell session.<br>
          A full session report with commands and files will follow when the session ends.<br>
          Consider blocking IP <span style="color:#f87171;font-family:monospace;">%s</span> immediately.
        </div>
      </td></tr>
    </table>

    <table width="100%%" style="background:#1f2937;border-radius:12px;">
      <tr><td style="padding:16px 20px;">
        <table cellpadding="0" cellspacing="0"><tr>
          <td style="color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;padding-right:16px;">TIMESTAMP</td>
          <td style="color:#a78bfa;font-family:monospace;font-size:13px;">%s</td>
        </tr></table>
      </td></tr>
    </table>

  </td></tr>

  <tr>
    <td style="background:#0d1117;padding:20px 40px;border-top:1px solid #1f2937;">
      <table width="100%%"><tr>
        <td><div style="color:#374151;font-size:11px;">🛡️ <span style="color:#6b7280;">Cerberus</span> — Automated Security Alert</div></td>
        <td align="right"><div style="color:#374151;font-size:10px;font-family:monospace;">CERBERUS-v1.0</div></td>
      </tr></table>
    </td>
  </tr>

</table>
</td></tr></table>
</body></html>`,
        event.Timestamp.In(moroccoTZ).Format("Monday, January 02 2006 — 15:04:05 -07:00"),
        country, event.SensorID, location,
        event.SourceIP, username, password,
        event.SourceIP,
        event.Timestamp.In(moroccoTZ).Format("Mon, 02 Jan 2006 15:04:05 -0700"),
    )
}

func buildGroupedAttackEmail(attempts []SecurityEvent, lastEvent SecurityEvent) string {
    country := "Unknown"
    location := "Unknown"
    if lastEvent.AttackerCountry != nil {
        country = *lastEvent.AttackerCountry
    }
    if lastEvent.SensorLocation != nil {
        location = *lastEvent.SensorLocation
    }

    attemptsHTML := ""
    for i, att := range attempts {
        user := "N/A"
        pass := "N/A"
        if att.Payload != nil {
            if att.Payload.UsernameAttempted != nil {
                user = *att.Payload.UsernameAttempted
            }
            if att.Payload.PasswordAttempted != nil {
                pass = *att.Payload.PasswordAttempted
            }
        }
        attemptsHTML += fmt.Sprintf(`
        <tr style="border-bottom:1px solid #374151;">
          <td style="padding:12px 20px;color:#6b7280;font-size:12px;font-weight:600;">ATTEMPT %d</td>
          <td style="padding:12px 20px;">
            <span style="background:#3b82f620;color:#60a5fa;font-family:monospace;font-size:13px;padding:3px 8px;border-radius:5px;">%s</span>
            &nbsp;/&nbsp;
            <span style="background:#f59e0b20;color:#fbbf24;font-family:monospace;font-size:13px;padding:3px 8px;border-radius:5px;">%s</span>
          </td>
          <td style="padding:12px 20px;color:#6b7280;font-family:monospace;font-size:11px;">%s</td>
        </tr>`,
            i+1, user, pass,
            att.Timestamp.In(moroccoTZ).Format("15:04:05 -07:00"))
    }

    return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#0a0e1a;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%%" cellpadding="0" cellspacing="0" style="background-color:#0a0e1a;padding:40px 20px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="background-color:#111827;border-radius:16px;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,0.5);">

  <tr>
    <td style="background:linear-gradient(135deg,#1a1f35,#0d1117,#1a0a0a);padding:0;">
      <table width="100%%" cellpadding="0" cellspacing="0"><tr>
        <td style="padding:30px 40px 20px;">
          <table cellpadding="0" cellspacing="0"><tr>
            <td style="background:linear-gradient(135deg,#ef4444,#dc2626);border-radius:12px;padding:10px 14px;font-size:22px;">🛡️</td>
            <td style="padding-left:14px;">
              <div style="color:#fff;font-size:20px;font-weight:700;letter-spacing:1px;">CERBERUS</div>
              <div style="color:#6b7280;font-size:12px;letter-spacing:2px;margin-top:2px;">SECURITY MONITORING SYSTEM</div>
            </td>
          </tr></table>
        </td>
        <td align="right" style="padding:30px 40px 20px;">
          <span style="background-color:#dc3545;color:#fff;font-size:11px;font-weight:700;letter-spacing:2px;padding:6px 14px;border-radius:20px;">IP BLOCKED</span>
        </td>
      </tr></table>
    </td>
  </tr>

  <tr>
    <td style="background:linear-gradient(135deg,#7f1d1d,#991b1b);padding:20px 40px;">
      <table cellpadding="0" cellspacing="0"><tr>
        <td style="font-size:28px;padding-right:16px;">🔒</td>
        <td>
          <div style="color:#fecaca;font-size:11px;font-weight:600;letter-spacing:3px;margin-bottom:4px;">BRUTE FORCE ATTACK DETECTED</div>
          <div style="color:#fff;font-size:22px;font-weight:800;">%d Attempts — IP Automatically Blocked</div>
          <div style="color:#fca5a5;font-size:13px;margin-top:4px;">%s</div>
        </td>
      </tr></table>
    </td>
  </tr>

  <tr><td style="padding:32px 40px;">

    <table width="100%%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;"><tr>
      <td width="33%%" style="padding-right:8px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">🌍</div>
          <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">ATTACKER ORIGIN</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
      <td width="33%%" style="padding:0 4px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">📡</div>
          <div style="color:#9ca3af;font-size:10px;letter-spacing:2px;margin-bottom:6px;">SENSOR ID</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
      <td width="33%%" style="padding-left:8px;">
        <table width="100%%" style="background:#1f2937;border-radius:12px;border:1px solid #374151;"><tr><td style="padding:18px;text-align:center;">
          <div style="font-size:24px;margin-bottom:8px;">📍</div>
	  <div style="color:#9ca3af;font-size:10px;letter-spacing:1px;margin-bottom:6px;white-space:nowrap;">HONEYPOT LOCATION</div>
          <div style="color:#f9fafb;font-size:15px;font-weight:700;">%s</div>
        </td></tr></table>
      </td>
    </tr></table>

    <div style="color:#f9fafb;font-size:13px;font-weight:700;letter-spacing:2px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #1f2937;">
      ATTACKER SOURCE
    </div>
    <table width="100%%" style="background:#1f2937;border-radius:12px;margin-bottom:24px;">
      <tr><td style="padding:14px 20px;">
        <span style="background:#ef444420;color:#f87171;font-family:monospace;font-size:16px;font-weight:700;padding:6px 14px;border-radius:6px;border:1px solid #ef444440;">%s</span>
        <span style="color:#6b7280;font-size:12px;margin-left:12px;">— Blocked for 2 minutes after %d failed attempts</span>
      </td></tr>
    </table>

    <div style="color:#f9fafb;font-size:13px;font-weight:700;letter-spacing:2px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #1f2937;">
      CREDENTIALS ATTEMPTED
    </div>
    <table width="100%%" style="background:#1f2937;border-radius:12px;margin-bottom:24px;overflow:hidden;">
      <tr style="background:#374151;">
        <td style="padding:10px 20px;color:#9ca3af;font-size:11px;font-weight:700;letter-spacing:1px;width:15%%;">#</td>
        <td style="padding:10px 20px;color:#9ca3af;font-size:11px;font-weight:700;letter-spacing:1px;">USERNAME / PASSWORD</td>
        <td style="padding:10px 20px;color:#9ca3af;font-size:11px;font-weight:700;letter-spacing:1px;">TIME</td>
      </tr>
      %s
    </table>

    <table width="100%%" style="background:linear-gradient(135deg,#7c3aed20,#4f46e520);border:1px solid #7c3aed40;border-radius:12px;margin-bottom:24px;">
      <tr><td style="padding:20px 24px;">
        <div style="color:#a78bfa;font-size:12px;font-weight:700;letter-spacing:2px;margin-bottom:8px;">RECOMMENDED ACTIONS</div>
        <div style="color:#c4b5fd;font-size:13px;line-height:1.8;">
          • IP <span style="color:#f87171;font-family:monospace;">%s</span> has been automatically blocked for 2 minutes<br>
          • Consider adding this IP to your permanent firewall blocklist<br>
          • Review if credentials attempted match any real system accounts<br>
          • Monitor for further attempts from this IP range
        </div>
      </td></tr>
    </table>

    <table width="100%%" style="background:#1f2937;border-radius:12px;">
      <tr><td style="padding:16px 20px;">
        <table cellpadding="0" cellspacing="0"><tr>
          <td style="color:#6b7280;font-size:12px;font-weight:600;letter-spacing:1px;padding-right:16px;">TIMESTAMP</td>
          <td style="color:#a78bfa;font-family:monospace;font-size:13px;">%s</td>
        </tr></table>
      </td></tr>
    </table>

  </td></tr>

  <tr>
    <td style="background:#0d1117;padding:20px 40px;border-top:1px solid #1f2937;">
      <table width="100%%"><tr>
        <td><div style="color:#374151;font-size:11px;">🛡️ <span style="color:#6b7280;">Cerberus</span> — Automated Security Alert</div>
        <div style="color:#374151;font-size:10px;margin-top:4px;">This is an automated message. Do not reply to this email.</div></td>
        <td align="right"><div style="color:#374151;font-size:10px;font-family:monospace;">CERBERUS-v1.0</div></td>
      </tr></table>
    </td>
  </tr>

</table>
</td></tr></table>
</body></html>`,
        len(attempts),
        lastEvent.Timestamp.In(moroccoTZ).Format("Monday, January 02 2006 — 15:04:05 -07:00"),
        country, lastEvent.SensorID, location,
        lastEvent.SourceIP, len(attempts),
        attemptsHTML,
        lastEvent.SourceIP,
        lastEvent.Timestamp.In(moroccoTZ).Format("Mon, 02 Jan 2006 15:04:05 -0700"),
    )
}

// ---------------- DB ----------------

func getDatabaseURL() string {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		log.Fatal("DATABASE_URL environment variable not set")
	}
	return url
}

// ---------------- HANDLERS ----------------

func (a *App) health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (a *App) ingestEvent(c *gin.Context) {
	var event SecurityEvent

	if err := c.ShouldBindJSON(&event); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	//log.Println("🔥 Received event - vector:", event.Vector, "| ip:", event.SourceIP)

	var usernameAttempted, passwordAttempted *string
	commandsExecuted := []string{}
	filesDropped := []string{}

	if event.Payload != nil {
		usernameAttempted = event.Payload.UsernameAttempted
		passwordAttempted = event.Payload.PasswordAttempted
		if event.Payload.CommandsExecuted != nil {
			commandsExecuted = event.Payload.CommandsExecuted
		}
		if event.Payload.FilesDropped != nil {
			filesDropped = event.Payload.FilesDropped
		}
	}

	commandsJSON, _ := json.Marshal(commandsExecuted)
	filesJSON, _ := json.Marshal(filesDropped)

		query := `
	    INSERT INTO security_events (
		event_id, timestamp, sensor_id, sensor_location,
		source_ip, attacker_country, vector, interaction_level,
		username_attempted, password_attempted,
		commands_executed, files_dropped
	    ) VALUES (
		$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb
	    ) ON CONFLICT (event_id) DO NOTHING
	`
	_, err := a.db.Exec(c.Request.Context(), query,
	    event.EventID,
	    event.Timestamp,
	    event.SensorID,
	    event.SensorLocation,
	    event.SourceIP,
	    event.AttackerCountry,
	    event.Vector,
	    event.InteractionLevel,
	    usernameAttempted,
	    passwordAttempted,
	    string(commandsJSON),
	    string(filesJSON),
	)

	if err != nil {
		logError(fmt.Sprintf("DB insert failed: %v", err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// -------- LOG EVENT (masque health/heartbeat, affiche uniquement les vrais events) --------
	usernameLog := "?"
	passwordLog := "?"
	if event.Payload != nil {
		if event.Payload.UsernameAttempted != nil {
			usernameLog = *event.Payload.UsernameAttempted
		}
		if event.Payload.PasswordAttempted != nil {
			passwordLog = *event.Payload.PasswordAttempted
		}
	}
	logEvent(event, usernameLog, passwordLog)

			// -------- NOTIFICATIONS --------
	vector := strings.ToLower(event.Vector)
	interactionLevel := ""
	if event.InteractionLevel != nil {
	    interactionLevel = *event.InteractionLevel
	}
	isLoginAlert := interactionLevel == "shell"
	isLoginFailed := interactionLevel == "login_failed"
	isCowrie := strings.Contains(strings.ToLower(event.SensorID), "cowrie")

	if vector == "ssh" || vector == "http" || vector == "smtp" {

	    if isCowrie {
		if isLoginAlert {
		    subject := fmt.Sprintf("Cerberus Alert — Shell Access Granted (%s)", event.SourceIP)
		    message := buildLoginAlertEmail(event)
		    go a.sendEmailToAll(subject, message)
		} else if !isLoginFailed {
		    subject := fmt.Sprintf("Cerberus Alert — Attacker Session Report (%s)", event.SourceIP)
		    message := buildEmailMessage(event)
		    go a.sendEmailToAll(subject, message)
		}

	    } else if interactionLevel == "high" {
		go func(ev SecurityEvent) {
		    time.Sleep(800 * time.Millisecond)
		    attempts := a.fetchRecentAttempts(context.Background(), ev.SourceIP, vector, ev.SensorID)
		    if len(attempts) == 0 {
			attempts = []SecurityEvent{ev}
		    }
		    subject := buildEmailSubject(ev)
		    message := buildGroupedAttackEmail(attempts, ev)
		    a.sendEmailToAll(subject, message)
		}(event)
	    }
	    // "low" → aucune action, l'event est déjà en DB, on attend le "high"
	}
	c.JSON(http.StatusOK, gin.H{"status": "success"})
}

func (a *App) heartbeat(c *gin.Context) {
	var hb struct {
		SensorID string `json:"sensor_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&hb); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	_, err := a.db.Exec(c.Request.Context(),
		`INSERT INTO sensor_heartbeats (sensor_id, last_seen)
		 VALUES ($1, NOW())
		 ON CONFLICT (sensor_id) DO UPDATE SET last_seen = NOW()`,
		hb.SensorID)

	if err != nil {
		log.Println("❌ Heartbeat DB error:", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (a *App) fetchRecentAttempts(ctx context.Context, ip, vector, sensorID string) []SecurityEvent {
	rows, err := a.db.Query(ctx, `
		SELECT timestamp, sensor_id, sensor_location, source_ip,
		       attacker_country, vector, interaction_level,
		       username_attempted, password_attempted
		FROM security_events
		WHERE source_ip = $1 AND vector = $2 AND sensor_id = $3
		  AND timestamp > NOW() - INTERVAL '2 minutes'
		ORDER BY timestamp ASC
	`, ip, vector, sensorID)

	if err != nil {
		logError(fmt.Sprintf("fetchRecentAttempts query failed: %v", err))
		return nil
	}
	defer rows.Close()

	var attempts []SecurityEvent
	for rows.Next() {
		var ev SecurityEvent
		var sensorLoc, country, level, username, password *string

		err := rows.Scan(&ev.Timestamp, &ev.SensorID, &sensorLoc, &ev.SourceIP,
			&country, &ev.Vector, &level, &username, &password)
		if err != nil {
			continue
		}

		ev.SensorLocation = sensorLoc
		ev.AttackerCountry = country
		ev.InteractionLevel = level
		ev.Payload = &Payload{
			UsernameAttempted: username,
			PasswordAttempted: password,
		}
		attempts = append(attempts, ev)
	}
	return attempts
}

// ---------------- MAIN ----------------

func main() {
	godotenv.Load()

	ctx := context.Background()

	pool, err := pgxpool.New(ctx, getDatabaseURL())
	if err != nil {
		log.Fatalf("Failed to connect to DB: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("DB ping failed: %v", err)
	}
	logInfo("Database connected")

	app := &App{db: pool}

	gin.SetMode(gin.ReleaseMode)
	gin.DefaultWriter = io.Discard

	r := gin.New()
	r.Use(gin.Recovery())

	r.GET("/health", app.health)
	r.POST("/api/v1/ingest", app.ingestEvent)
	r.POST("/api/v1/heartbeat", app.heartbeat)

	fmt.Println("")
	fmt.Println("  Cerberus Core API")
	fmt.Println("  " + strings.Repeat("─", 50))
	fmt.Println("  Database    : Connected")
	fmt.Println("  Port        : 8000")
	fmt.Println("  Endpoint    : /api/v1/ingest")
	fmt.Println("  " + strings.Repeat("─", 50))
	fmt.Println("")
	logInfo("READY — Accepting security events...")
	fmt.Println("")

	// -------- GRACEFUL SHUTDOWN --------
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("")
		logInfo("SHUTDOWN — Core API stopping...")
		pool.Close()
		os.Exit(0)
	}()

	if err := r.Run(":8000"); err != nil {
		logError(fmt.Sprintf("server failed: %v", err))
	}
}
