"""Opção B - Analisador de Logs (deteção de ataques em auth.log)."""
import csv          # escrever ficheiros CSV
import ipaddress    # validar endereços IP
import os           # caminhos e pastas
import re           # expressões regulares (procurar padrões no texto)

TOP = 10            # quantos IPs e utilizadores aparecem no top


def somar(dicionario, chave, n=1):
    """Soma n ao contador de uma chave (cria-a se ainda não existir)."""
    dicionario[chave] = dicionario.get(chave, 0) + n  # get devolve 0 se não existir


def ordenar(dicionario):
    """Lista de (chave, total), do maior para o menor."""
    # par é (chave, total); par[1] manda ordenar pelo total
    return sorted(dicionario.items(), key=lambda par: par[1], reverse=True)


def extrair(linha):
    """Devolve (sucesso, utilizador, ip), ou None se a linha não for um login."""
    # 1. Descobrir se a linha é uma falha, um sucesso ou outra coisa
    if "Failed password for " in linha or "Failed publickey for " in linha:
        sucesso = False
    elif "Accepted password for " in linha or "Accepted publickey for " in linha:
        sucesso = True
    else:
        return None  # não é uma tentativa de login, ignora-se

    # 2. Ficar só com o texto depois de " for "
    resto = linha.split(" for ", 1)[1]
    if " from " not in resto:
        return None  # linha incompleta
    # rsplit: usa o ÚLTIMO "from", porque o nome de utilizador é escolhido pelo atacante
    utilizador, origem = resto.rsplit(" from ", 1)
    # Utilizadores que não existem aparecem como "invalid user nome"
    if utilizador.startswith("invalid user "):
        utilizador = utilizador[len("invalid user "):]  # corta esse prefixo

    # 3. O IP é a primeira palavra depois do "from"
    partes = origem.split()
    if not partes:
        return None
    try:
        ipaddress.ip_address(partes[0])  # garante que é mesmo um IP
    except ValueError:
        return None
    return sucesso, utilizador, partes[0]


def analisar(caminho):
    """Lê o ficheiro linha a linha e conta tudo."""
    # ips = falhas por IP; ips_ok = sucessos por IP
    dados = {"falhados": 0, "sucessos": 0, "ips": {}, "ips_ok": {},
             "utilizadores": {}, "horas": {}}

    # errors="replace" evita que um caracter estranho faça o programa parar
    with open(caminho, "r", encoding="utf-8", errors="replace") as ficheiro:
        for linha in ficheiro:
            resultado = extrair(linha)
            if resultado is None:
                continue  # passa à linha seguinte
            sucesso, utilizador, ip = resultado

            # "message repeated 5 times: [...]" vale por 5 tentativas
            repetida = re.search(r"message repeated (\d+) times", linha)
            n = int(repetida.group(1)) if repetida else 1

            if sucesso:
                dados["sucessos"] += n
                somar(dados["ips_ok"], ip, n)
            else:
                dados["falhados"] += n
                somar(dados["ips"], ip, n)
                somar(dados["utilizadores"], utilizador, n)
                # Procura HH:MM:SS e guarda só a hora (HH)
                hora = re.search(r"(\d{2}):\d{2}:\d{2}", linha)
                if hora:
                    somar(dados["horas"], hora.group(1), n)
    return dados


def criar_relatorio(dados, suspeitos, limite):
    """Constrói o texto do relatório."""
    # Junta-se cada linha a uma lista e no fim transforma-se num só texto
    linhas = ["=== RELATÓRIO DE ANÁLISE DO auth.log ===",
              f"Logins falhados:     {dados['falhados']}",
              f"Logins com sucesso:  {dados['sucessos']}",
              "", f"--- Top {TOP} IPs atacantes ---"]
    for ip, total in ordenar(dados["ips"])[:TOP]:  # [:TOP] = só os primeiros
        linhas.append(f"{ip:<40} {total}")         # <40 alinha em colunas

    linhas += ["", f"--- Top {TOP} utilizadores mais visados ---"]
    for nome, total in ordenar(dados["utilizadores"])[:TOP]:
        # !r mostra o nome entre plicas e torna visíveis caracteres escondidos
        linhas.append(f"{nome!r:<40} {total}")

    linhas += ["", f"--- Brute-force (mais de {limite} falhas) ---"]
    if not suspeitos:
        linhas.append("Nenhum IP ultrapassou o limite.")
    for ip, total in suspeitos:
        aviso = ""
        # Muitas falhas e também um sucesso: a conta pode estar comprometida
        if ip in dados["ips_ok"]:
            aviso = "  <-- ATENÇÃO: também teve login com sucesso!"
        linhas.append(f"{ip:<40} {total}{aviso}")

    # Gráfico de barras com "#": a hora com mais ataques tem 30
    linhas += ["", "--- Ataques por hora do dia ---"]
    maximo = max(dados["horas"].values(), default=0)
    for hora, total in sorted(dados["horas"].items()):
        barra = "#" * max(1, round(total / maximo * 30))
        linhas.append(f"{hora}h {total:>7}  {barra}")
    return "\n".join(linhas) + "\n"


def escrever_csv(nome, cabecalho, linhas):
    """Grava uma tabela num ficheiro CSV."""
    # utf-8-sig e ";" para abrir bem no Excel em português
    with open(nome, "w", newline="", encoding="utf-8-sig") as ficheiro:
        escritor = csv.writer(ficheiro, delimiter=";")
        escritor.writerow(cabecalho)  # primeira linha: nomes das colunas
        escritor.writerows(linhas)    # restantes linhas: os dados


def seguro(texto):
    """Impede que o Excel execute um nome de utilizador como fórmula."""
    return "'" + texto if texto.startswith(("=", "+", "-", "@")) else texto


def pedir_dados():
    """Pede o ficheiro e o limite, repetindo até serem válidos."""
    while True:
        # strip('"') tira as aspas de um caminho colado do Explorador do Windows
        caminho = input("Caminho do auth.log: ").strip().strip('"')
        try:
            dados = analisar(caminho)
            break  # correu bem, sai do ciclo
        except OSError as erro:
            print("Não consegui ler o ficheiro:", erro)

    while True:
        texto = input("Limite de tentativas para brute-force: ").strip()
        if texto.isdecimal():  # só aceita algarismos
            return dados, int(texto)
        print("Escreve um número inteiro (ex.: 5).")


def main():
    dados, limite = pedir_dados()
    # IPs com MAIS falhas do que o limite
    suspeitos = [(ip, n) for ip, n in ordenar(dados["ips"]) if n > limite]

    # Grava os ficheiros na pasta do script, seja de onde for que é executado
    pasta = os.path.dirname(os.path.abspath(__file__))
    os.chdir(pasta)

    # Relatório: mostra no ecrã e grava em ficheiro
    relatorio = criar_relatorio(dados, suspeitos, limite)
    print("\n" + relatorio)
    with open("relatorio.txt", "w", encoding="utf-8") as ficheiro:
        ficheiro.write(relatorio)

    # Exportar CSV. O set junta os IPs com falhas e com sucessos sem repetir
    todos_ips = set(dados["ips"]) | set(dados["ips_ok"])
    nomes_suspeitos = [ip for ip, n in suspeitos]
    escrever_csv("ips.csv", ["ip", "falhados", "sucessos", "brute_force"],
                 [[ip, dados["ips"].get(ip, 0), dados["ips_ok"].get(ip, 0),
                   "sim" if ip in nomes_suspeitos else "nao"]
                  for ip in sorted(todos_ips)])
    escrever_csv("utilizadores.csv", ["utilizador", "falhados"],
                 [[seguro(u), n] for u, n in ordenar(dados["utilizadores"])])
    escrever_csv("horas.csv", ["hora", "falhados"], sorted(dados["horas"].items()))

    # Lista de IPs a bloquear, um por linha
    with open("ips_bloquear.txt", "w", encoding="utf-8") as ficheiro:
        for ip in nomes_suspeitos:
            ficheiro.write(ip + "\n")

    print("Criados: relatorio.txt, ips.csv, utilizadores.csv, horas.csv, ips_bloquear.txt")
    print("Pasta:", pasta)
    print(f"IPs a bloquear ({len(nomes_suspeitos)}):", ", ".join(nomes_suspeitos) or "nenhum")


# Só corre o main() se o ficheiro for executado diretamente (e não importado)
if __name__ == "__main__":
    main()
