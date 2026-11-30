# GuardAI: Agente Inteligente para Ciberseguranca e Analise de Vulnerabilidades

Projeto desenvolvido para o desafio da DIO focado na construcao e especializacao de um agente inteligente (**GuardAI**) voltado para **Application Security (AppSec)**, revisao segura de codigo e mitigacao de vulnerabilidades.

## Arquitetura do Repositorio

- `prompts/guardai_system_prompt.md`: Definicao de persona, escopo tecnico e regras de classificacao (OWASP/CWE) do agente especialista em AppSec.
- `extensions/security_scanner.py`: Extensao personalizada em Python para analise estatica (SAST) de codigo-fonte, detectando segredos hardcoded, injecao de comandos, uso inseguro de `eval/exec` e padroes de SQL Injection.
- `knowledge_base/fundamentos_appsec_owasp.md`: Base de conhecimento estruturada com fundamentos de defesa, OWASP Top 10 e checklist de revisao segura integrada ao agente.

## Como Executar a Extensao de Auditoria

```bash
python extensions/security_scanner.py .


python extensions/security_scanner.py .