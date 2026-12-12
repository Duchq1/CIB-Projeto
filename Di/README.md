# Analisador de Logs SSH · Deteção de Ataques (`auth.log`)

Ferramenta em Python para análise de ficheiros de log de autenticação Linux (`auth.log`), focada na deteção de ataques de força bruta (*brute-force*) a serviços SSH, geração de relatórios e exportação de listas de bloqueio.

## Funcionalidades

### Obrigatórias

* **Leitura flexível de logs:** Permite abrir qualquer ficheiro `auth.log`.

* **Contagem de eventos:** Contabiliza logins falhados, logins com sucesso e número de ataques por endereço IP.

* **Rankings (Top 10):** Apresenta os IPs mais atacantes e os nomes de utilizador mais visados.

* **Deteção de Brute-Force:** Identifica automaticamente todos os IPs que ultrapassam o limite de tentativas falhadas definido pelo utilizador.

* **Relatório em ficheiro:** Guarda o resumo completo em `resultados/relatorio.txt`.

### Extras Implementados

* **Distribuição horária:** Mostra os ataques por hora do dia (00h–23h) com gráfico de barras proporcional no relatório.

* **Exportação em CSV:** Gera três ficheiros CSV prontos a abrir em Excel/LibreOffice (`ataques_por_ip.csv`, `utilizadores.csv` e `ataques_por_hora.csv`).

* **Lista de bloqueio:** Cria o ficheiro `ips_a_bloquear.txt` pronto a ser usado em regras de firewall.

### Boas Práticas de Segurança (Destaques)

* **Proteção contra *Log Injection* / Falsificação de IP:** A expressão regular ancora o processo `sshd` e captura o utilizador até ao último `from`, impedindo que nomes de utilizador maliciosos (ex.: `x from 8.8.8.8 port 22`) falsifiquem o IP atacante.

* **Alerta de Compromisso:** Deteta se algum IP suspeito de *brute-force* conseguiu efetuar um login com sucesso, destacando-o no relatório e comentando-o (`# REVER`) na lista de bloqueio para análise manual.

* **Validação de IPs (IPv4 e IPv6):** Utiliza o módulo `ipaddress` da biblioteca padrão e ignora endereços de *loopback* (`127.0.0.1` / `::1`) na lista de bloqueio.

* **Proteção contra *CSV Injection*:** Neutraliza nomes de utilizador começados por `=`, `+`, `-` ou `@` para evitar execução acidental de fórmulas em folhas de cálculo.

## Como Executar

1. Abre o terminal na pasta do projeto.

2. Executa o script:

   ```
   python3 analisador.py
   
   ```

3. Indica o caminho do ficheiro de log e o limite de tentativas para *brute-force*.

## Ficheiros Gerados

Após a execução, todos os resultados são guardados automaticamente na pasta `resultados`:

```
resultados/
├── relatorio.txt         # Relatório completo em texto com gráfico horário
├── ataques_por_ip.csv    # Lista de IPs, nº de tentativas e estado brute-force
├── utilizadores.csv      # Utilizadores mais visados e nº de tentativas
├── ataques_por_hora.csv  # Contagem de ataques das 00h às 23h
└── ips_a_bloquear.txt    # IPs prontos para bloqueio em firewall

```

## Importância

1. **Problema:** Servidores SSH expostos à internet sofrem ataques automatizados constantes; ler `auth.log` manualmente é inviável.

2. **Demonstração:** Correr `python3 analisador.py` com o ficheiro `auth.log` de exemplo e mostrar o relatório no terminal e os ficheiros criados em `resultados`.

3. **Diferenciais técnicos:** Mostrar como o programa detetou o caso crítico do IP `192.0.2.77` (que falhou várias vezes e acabou por entrar como `root`) e como ignorou a tentativa de falsificação de IP (`8.8.8.8`) na linha maliciosa.