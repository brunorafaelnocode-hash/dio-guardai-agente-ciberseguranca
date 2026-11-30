# Base de Conhecimento - Fundamentos de Seguranca para o GuardAI

## 1. OWASP Top 10 (Principais Vetores)
- **A01: Broken Access Control:** Validacao rigorosa de autorizacao no backend em todas as rotas e recursos (evitar IDOR).
- **A02: Cryptographic Failures:** Uso de TLS 1.2+, algoritmos modernos (AES-256-GCM, Argon2id/bcrypt para senhas) e proibicao de hashes fracos (MD5/SHA1).
- **A03: Injection (SQLi, XSS, Command Injection):** Separacao estrita entre dados e comandos via consultas parametrizadas e encoding contextual.
- **A05: Security Misconfiguration:** Remocao de credenciais padrao, desativacao de modo debug em producao e aplicacao de headers HTTP (CSP, HSTS, X-Frame-Options).
- **A07: Identification and Authentication Failures:** Implementacao de MFA, politica de senhas fortes e protecao contra forca bruta (rate limiting).

## 2. Checklist de Revisao Segura (Secure Code Review)
- Nunca confiar em dados vindos do cliente sem validacao de tipo, tamanho e formato.
- Gerenciar segredos exclusivamente fora do controle de versao.
- Registrar eventos de seguranca sem expor dados sensiveis ou tokens em logs.