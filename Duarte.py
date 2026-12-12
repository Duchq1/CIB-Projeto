"""Analisador de logs de autenticação (auth.log) - deteção de ataques."""

import csv
import ipaddress
import re


def extrair(linha):
    """Devolve (resultado, utilizador, ip, hora, vezes) ou None se não interessar."""
    if "sshd" not in linha:
        return None

    if "Failed password for " in linha:
        resultado = "falha"
        resto = linha.split("Failed password for ", 1)[1]
    elif "Accepted password for " in linha or "Accepted publickey for " in linha:
        resultado = "sucesso"
        resto = linha.split(" for ", 1)[1]
    else:
        return None

    if resto.startswith("invalid user "):
        resto = resto[len("invalid user "):]

    # rsplit: o nome de utilizador é escolhido pelo atacante e pode conter " from "
    partes = resto.rsplit(" from ", 1)
    if len(partes) != 2 or not partes[1].split():
        return None
    utilizador = partes[0]
    ip = partes[1].split()[0]

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    hora = None
    encontrado = re.search(r"(\d{2}):\d{2}:\d{2}", linha)
    if encontrado:
        hora = int(encontrado.group(1))

    # O syslog às vezes agrupa linhas: "message repeated 3 times: [ ... ]"
    vezes = 1
    repetida = re.search(r"message repeated (\d+) times", linha)
    if repetida:
        vezes = int(repetida.group(1))

    return resultado, utilizador, ip, hora, vezes


def somar(dicionario, chave, quantidade):
    dicionario[chave] = dicionario.get(chave, 0) + quantidade


def analisar(caminho):
    dados = {
        "falhas": 0,
        "sucessos": 0,
        "ips": {},            # IP -> falhas
        "ips_sucesso": {},    # IP -> sucessos
        "utilizadores": {},   # utilizador -> falhas
        "horas": {},          # hora -> falhas
        "suspeitos": [],      # (IP, utilizador) com sucesso depois de falhas
    }

    with open(caminho, "r", encoding="utf-8", errors="replace") as ficheiro:
        for linha in ficheiro:
            evento = extrair(linha)
            if evento is None:
                continue
            resultado, utilizador, ip, hora, vezes = evento

            if resultado == "falha":
                dados["falhas"] += vezes
                somar(dados["ips"], ip, vezes)
                somar(dados["utilizadores"], utilizador, vezes)
                if hora is not None:
                    somar(dados["horas"], hora, vezes)
            else:
                dados["sucessos"] += vezes
                somar(dados["ips_sucesso"], ip, vezes)
                if ip in dados["ips"]:
                    dados["suspeitos"].append((ip, utilizador))

    return dados


def ordenar(dicionario):
    """Lista de (chave, total), do maior para o menor."""
    return sorted(dicionario.items(), key=lambda par: (-par[1], str(par[0])))


def criar_relatorio(dados, limite, caminho_log):
    brute = [(ip, n) for ip, n in ordenar(dados["ips"]) if n > limite]
    linhas = [
        "=== RELATÓRIO DE ANÁLISE DE LOGS ===",
        f"Ficheiro analisado: {caminho_log}",
        f"Logins falhados: {dados['falhas']}",
        f"Logins com sucesso: {dados['sucessos']}",
        "",
        "--- Top 10 IPs atacantes ---",
    ]
    linhas += [f"{ip:<40} {n}" for ip, n in ordenar(dados["ips"])[:10]]

    linhas += ["", "--- Top 10 utilizadores mais visados ---"]
    linhas += [f"{u:<40} {n}" for u, n in ordenar(dados["utilizadores"])[:10]]

    linhas += ["", f"--- Brute-force (mais de {limite} falhas) ---"]
    linhas += [f"{ip:<40} {n}" for ip, n in brute] or ["Nenhum"]

    linhas += ["", "--- Ataques por hora do dia ---"]
    for hora in range(24):
        total = dados["horas"].get(hora, 0)
        barra = ""
        if total:
            maximo = max(dados["horas"].values())
            barra = "#" * max(1, total * 40 // maximo)
        linhas.append(f"{hora:02d}h {total:>6} {barra}")

    linhas += ["", "--- ALERTA: login com sucesso depois de falhas ---"]
    suspeitos = sorted(set(dados["suspeitos"]))
    linhas += [f"{ip} entrou como {u}" for ip, u in suspeitos] or ["Nenhum"]

    return "\n".join(linhas) + "\n", brute


def exportar_csv(dados, limite, caminho):
    with open(caminho, "w", newline="", encoding="utf-8") as ficheiro:
        escritor = csv.writer(ficheiro)
        escritor.writerow(["ip", "falhas", "sucessos", "brute_force"])
        todos = set(dados["ips"]) | set(dados["ips_sucesso"])
        for ip in sorted(todos, key=lambda i: (-dados["ips"].get(i, 0), i)):
            falhas = dados["ips"].get(ip, 0)
            sucessos = dados["ips_sucesso"].get(ip, 0)
            escritor.writerow([ip, falhas, sucessos, "sim" if falhas > limite else "nao"])


def pedir_limite():
    while True:
        resposta = input("Limite de tentativas para brute-force: ").strip()
        if resposta.isdecimal():
            return int(resposta)
        print("Escreve um número inteiro (0 ou mais).")


def main():
    caminho = input("Caminho do auth.log: ").strip().strip('"')
    try:
        dados = analisar(caminho)
    except OSError as erro:
        print(f"Não consegui abrir o ficheiro: {erro}")
        return

    if dados["falhas"] == 0 and dados["sucessos"] == 0:
        print("Não encontrei logins SSH. Confirma o formato do log.")
        return

    limite = pedir_limite()
    relatorio, brute = criar_relatorio(dados, limite, caminho)
    print("\n" + relatorio)

    with open("relatorio.txt", "w", encoding="utf-8") as ficheiro:
        ficheiro.write(relatorio)

    exportar_csv(dados, limite, "resultados.csv")

    with open("ips_bloquear.txt", "w", encoding="utf-8") as ficheiro:
        for ip, _ in brute:
            ficheiro.write(ip + "\n")

    print("Criados: relatorio.txt, resultados.csv, ips_bloquear.txt")


if __name__ == "__main__":
    main()
