import re
import sys
from pathlib import Path

REGRAS_APPSEC = [
    {
        "id": "APPSEC-001",
        "nome": "Possivel Credencial ou Segredo Hardcoded",
        "severidade": "ALTA",
        "cwe": "CWE-798",
        "padrao": re.compile(r"(password|passwd|secret|api_key|token)\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
        "remediacao": "Mova credenciais para variaveis de ambiente (.env) ou um cofre de segredos."
    },
    {
        "id": "APPSEC-002",
        "nome": "Uso de eval() ou exec() com risco de Code Injection",
        "severidade": "CRITICA",
        "cwe": "CWE-95",
        "padrao": re.compile(r"\b(eval|exec)\s*\("),
        "remediacao": "Substitua por parsers seguros como ast.literal_eval() ou json.loads()."
    },
    {
        "id": "APPSEC-003",
        "nome": "Execucao de Subprocesso com shell=True (Command Injection)",
        "severidade": "ALTA",
        "cwe": "CWE-78",
        "padrao": re.compile(r"subprocess\.(run|Popen|call)\(.*shell\s*=\s*True"),
        "remediacao": "Passe argumentos como lista e utilize shell=False."
    },
    {
        "id": "APPSEC-004",
        "nome": "Concatenacao de String em Query SQL (SQL Injection)",
        "severidade": "CRITICA",
        "cwe": "CWE-89",
        "padrao": re.compile(r"(SELECT|INSERT|UPDATE|DELETE).*(\+|f['\"])", re.IGNORECASE),
        "remediacao": "Utilize queries parametrizadas (prepared statements)."
    }
]


def analisar_arquivo(caminho: Path):
    achados = []
    linhas = caminho.read_text(encoding="utf-8", errors="ignore").splitlines()
    for num_linha, texto in enumerate(linhas, start=1):
        for regra in REGRAS_APPSEC:
            if regra["padrao"].search(texto):
                achados.append({
                    "arquivo": str(caminho),
                    "linha": num_linha,
                    "regra": f"{regra['id']} - {regra['nome']}",
                    "severidade": regra["severidade"],
                    "cwe": regra["cwe"],
                    "remediacao": regra["remediacao"]
                })
    return achados


if __name__ == "__main__":
    alvo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    arquivos = [alvo] if alvo.is_file() else list(alvo.rglob("*.py"))
    total = 0
    for arq in arquivos:
        for item in analisar_arquivo(arq):
            total += 1
            print(f"[{item['severidade']}] {item['regra']} ({item['cwe']}) -> {item['arquivo']}:{item['linha']}")
            print(f"   Remediacao: {item['remediacao']}")
    print(f"\nAuditoria concluida. Total de achados: {total}")