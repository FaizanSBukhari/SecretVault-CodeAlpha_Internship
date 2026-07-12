# 🔐 SecureVault - Data Leak Prevention System

A cloud-based security system that protects user data against SQL injection attacks using AES-256 encryption, JWT authentication, and capability-based access control.

## 🚀 Features

- ✅ **SQL Injection Protection** - Parameterized queries with query allowlist
- ✅ **AES-256 Encryption** - GCM mode with authentication tags
- ✅ **Capability Code Mechanism** - JWT tokens with granular permissions
- ✅ **Double-Layer Security** - Authentication + Encryption
- ✅ **Tamper-Proof Audit Logs** - Blockchain-like chain verification
- ✅ **Lightweight & Scalable** - Runs on Ubuntu, deployable to cloud

## 🛠️ Tech Stack

- **Backend:** Node.js, Express
- **Database:** PostgreSQL
- **Encryption:** AES-256-GCM (Node.js crypto)
- **Authentication:** JWT with Capabilities
- **Deployment:** Ubuntu, Docker, AWS Lambda

## 📋 API Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/health` | Health check | No |
| POST | `/api/register` | Register user | No |
| POST | `/api/login` | Login user | No |
| POST | `/api/secrets` | Store encrypted secret | Yes (write) |
| GET | `/api/secrets` | Read encrypted secrets | Yes (read) |
| DELETE | `/api/secrets/:id` | Delete secret | Yes (delete) |

## 🔧 Installation

### Prerequisites
- Ubuntu 20.04+
- Node.js 18+
- PostgreSQL 14+

### Setup

1. Clone the repository:
```bash
git clone https://github.com/yourusername/securevault.git
cd securevault
