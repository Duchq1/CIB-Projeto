#!/usr/bin/env python3
"""Analisador de Logs - deteção de ataques SSH num auth.log (Linux)."""

import csv
import ipaddress
import os
import re
from collections import Counter

PASTA_SAIDA = "resultados"
TOP = 10

# Exemplo de linha:
# Dec 12 06:25:01 srv sshd[812]: Failed password for invalid user admin from 1.2.3.4 port 41200 ssh2
# O início está preso ao nome do processo (sshd) e o utilizador vai até ao
# ÚLTIMO " from ", para que um nome de utilizador malicioso não falsifique o IP.
PADRAO = re.compile(
    r"^[^\[\]]*?\bsshd(?:-session)?(?:\[\d+\])?: "
    r"(Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(.*) from (\S+) port \d+"
)
# Serve para "Dec 12 06:25:01" e para "2026-12-12T06:25:01"
PADRAO_HORA = re.compile(r"(\d{2}):\d{2}:\d{2}")


# ---------- Entrada de dados ----------

def pedir_ficheiro():
    """Pede o caminho do log até conseguir abri-lo."""
    while True:
        caminho = input("Caminho do auth.log [auth.log]: ").strip() or "auth.log"
        caminho = os.path.expanduser(caminho)
        try:
            with open(caminho, errors="replace") as f:
                f.readline()
            return caminho
        except FileNotFoundError:
            print("  Ficheiro não encontrado.")
        except PermissionError:
            print("  Sem permissão. Tenta: sudo python3 analisador.py")
        except IsADirectoryError:
            print("  Isso é uma pasta, não um ficheiro.")


def pedir_limite():
    """Pede o limite de tentativas falhadas para considerar brute-force."""
    while True:
        texto = input("Limite de tentativas para brute-force [5]: ").strip() or "5"
        if texto.isdecimal() and int(texto) > 0:
            return int(texto)
        print("  Escreve um número inteiro maior que 0.")


# ---------- Análise ----------

def ip_valido(texto):
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def analisar(caminho):
    """Lê o log linha a linha e devolve todas as contagens."""
    dados = {
        "linhas": 0,
        "falhados": 0,
        "sucesso": 0,
        "ips": Counter(),           # IP -> tentativas falhadas
        "utilizadores": Counter(),  # utilizador -> tentativas falhadas
        "horas": Counter(),         # hora (0-23) -> tentativas falhadas
        "entradas": Counter(),      # (utilizador, IP) -> logins com sucesso
    }

    with open(caminho, errors="replace") as f:
        for linha in f:
            dados["linhas"] += 1
            encontrado = PADRAO.search(linha)
            if not encontrado:
                continue

            resultado, utilizador, ip = encontrado.groups()
            if not ip_valido(ip):
                continue

            if resultado == "Accepted":
                dados["sucesso"] += 1
                dados["entradas"][(utilizador, ip)] += 1
                continue

            dados["falhados"] += 1
            dados["ips"][ip] += 1
            dados["utilizadores"][utilizador] += 1
            hora = PADRAO_HORA.search(linha)
            if hora:
                dados["horas"][int(hora.group(1))] += 1

    return dados


def detetar_brute_force(dados, limite):
    """IPs com MAIS tentativas falhadas do que o limite."""
    return [(ip, n) for ip, n in dados["ips"].most_common() if n > limite]


# ---------- Saída ----------

def construir_relatorio(dados, suspeitos, caminho, limite):
    r = []
    r.append("=" * 50)
    r.append("RELATÓRIO DE ANÁLISE DE LOGS")
    r.append("=" * 50)
    r.append(f"Ficheiro analisado : {caminho}")
    r.append(f"Linhas lidas       : {dados['linhas']}")
    r.append(f"Logins falhados    : {dados['falhados']}")
    r.append(f"Logins com sucesso : {dados['sucesso']}")
    r.append(f"IPs atacantes      : {len(dados['ips'])}")

    r.append(f"\n--- Top {TOP} IPs atacantes ---")
    for ip, n in dados["ips"].most_common(TOP):
        r.append(f"{ip:<40} {n}")

    r.append(f"\n--- Top {TOP} utilizadores mais visados ---")
    for utilizador, n in dados["utilizadores"].most_common(TOP):
        r.append(f"{utilizador!r:<40} {n}")

    r.append(f"\n--- Brute-force (mais de {limite} tentativas) ---")
    for ip, n in suspeitos:
        r.append(f"{ip:<40} {n}")
    if not suspeitos:
        r.append("Nenhum IP ultrapassou o limite.")

    r.append("\n--- ALERTA: IPs suspeitos que conseguiram entrar ---")
    ips_suspeitos = {ip for ip, _ in suspeitos}
    alertas = [(u, ip) for u, ip in dados["entradas"] if ip in ips_suspeitos]
    for utilizador, ip in alertas:
        r.append(f"{ip} entrou como {utilizador!r}: verificar!")
    if not alertas:
        r.append("Nenhum.")

    r.append("\n--- Ataques por hora do dia ---")
    maximo = max(dados["horas"].values(), default=0)
    for hora in range(24):
        n = dados["horas"][hora]
        barra = "#" * round(n / maximo * 30) if maximo else ""
        r.append(f"{hora:02d}h | {n:>6} {barra}")

    return "\n".join(r) + "\n"


def seguro_csv(texto):
    """Impede que o Excel/LibreOffice trate um nome como fórmula."""
    return "'" + texto if texto.startswith(("=", "+", "-", "@")) else texto


def escrever_csv(nome, cabecalho, linhas):
    with open(os.path.join(PASTA_SAIDA, nome), "w", newline="", encoding="utf-8") as f:
        escritor = csv.writer(f)
        escritor.writerow(cabecalho)
        escritor.writerows(linhas)


def exportar_csv(dados, limite):
    escrever_csv(
        "ataques_por_ip.csv",
        ["ip", "tentativas", "brute_force"],
        [(ip, n, "sim" if n > limite else "nao") for ip, n in dados["ips"].most_common()],
    )
    escrever_csv(
        "utilizadores.csv",
        ["utilizador", "tentativas"],
        [(seguro_csv(u), n) for u, n in dados["utilizadores"].most_common()],
    )
    escrever_csv(
        "ataques_por_hora.csv",
        ["hora", "tentativas"],
        [(hora, dados["horas"][hora]) for hora in range(24)],
    )


def gerar_bloqueio(dados, suspeitos):
    """Um IP por linha. Os que têm logins com sucesso ficam comentados."""
    com_sucesso = {ip for _, ip in dados["entradas"]}
    with open(os.path.join(PASTA_SAIDA, "ips_a_bloquear.txt"), "w", encoding="utf-8") as f:
        f.write("# IPs a bloquear\n")
        for ip, n in suspeitos:
            if ipaddress.ip_address(ip).is_loopback:
                continue
            if ip in com_sucesso:
                f.write(f"# REVER (teve login com sucesso): {ip}\n")
            else:
                f.write(ip + "\n")


# ---------- Programa principal ----------

def main():
    print("=== Analisador de Logs - deteção de ataques ===")
    caminho = pedir_ficheiro()
    limite = pedir_limite()

    dados = analisar(caminho)
    suspeitos = detetar_brute_force(dados, limite)
    relatorio = construir_relatorio(dados, suspeitos, caminho, limite)

    os.makedirs(PASTA_SAIDA, exist_ok=True)
    with open(os.path.join(PASTA_SAIDA, "relatorio.txt"), "w", encoding="utf-8") as f:
        f.write(relatorio)
    exportar_csv(dados, limite)
    gerar_bloqueio(dados, suspeitos)

    print()
    print(relatorio)
    print(f"Ficheiros guardados na pasta '{PASTA_SAIDA}/'.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nInterrompido.")