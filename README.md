# Moedacoin em C

Esta é uma simulação local para ler e executar em aula. Ela mostra como as
transações formam uma árvore de Merkle, como a raiz entra no hash de um bloco
e como cada bloco aponta para o anterior. Não há rede nem arquivos de dados:
as chaves e a cadeia são recriadas a cada execução.

## Preparar e executar no Linux Mint

Abra um terminal no Linux Mint. Antes de compilar, atualize a lista de pacotes
e instale o compilador C, os arquivos de desenvolvimento do OpenSSL e o
`xdg-open` (usado para abrir o vídeo):

```sh
sudo apt update
sudo apt install build-essential libssl-dev openssl xdg-utils
openssl version
```

O programa usa uma função introduzida no OpenSSL 3. Confirme que a última
linha mostra a versão 3.x. Depois, entre na pasta que contém `moedacoin.c` e
execute:

```sh
cc -std=c11 -Wall -Wextra -O2 moedacoin.c -o moedacoin -lcrypto
./moedacoin
```

A opção 3 abre o vídeo no navegador padrão; para demonstrá-la, execute o
programa numa sessão gráfica do Mint. Não é necessário atualizar todos os
pacotes do sistema com `apt upgrade` para compilar este exemplo.

## Roteiro de aula

1. Digite **1**. O programa começa com um bloco gênese vazio e um segundo bloco com três pagamentos assinados. A regra inicial distribui 10 moedas para Paula e 5 para Beatriz. Depois dos exemplos, Paula tem 8 e Beatriz tem 7. Compare as folhas e os pares impressos com a raiz Merkle exibida para o bloco.
2. Digite **2** e consulte a cadeia outra vez. O novo bloco aponta para o hash do anterior. Mesmo vazio, precisou encontrar um nonce que produza um hash menor que o target.
3. Digite **3**. A função `contrato_video` monta o pagamento de uma moeda de Paula para o contrato e minera o bloco. `aplicar` confere a assinatura, o saldo e o preço de uma moeda. Após a confirmação, o programa chama o navegador. Use uma sessão gráfica com navegador padrão configurado. Alguns navegadores pedem um clique para reproduzir o vídeo.
4. Digite **1**. Paula agora tem 7 moedas, Beatriz tem 7 e o contrato tem 1. Consultar verifica a cadeia inteira sem cobrar novamente nem reabrir o vídeo. Digite **0** para sair.

## Como ler o código

- **pagar / aplicar** — a assinatura Ed25519 cobre remetente, destinatário, valor e número de ordem. A ordem aumenta a cada pagamento do remetente. O nó conhece a chave pública de cada carteira.
- **merkle** — cada folha é o SHA256 dos quatro campos da transação seguidos pelos 64 bytes da assinatura. Numa árvore com três folhas A, B e C, o nível seguinte contém SHA256(A‖B) e SHA256(C‖C). A raiz é o hash da concatenação desses dois resultados. O símbolo ‖ significa concatenar os bytes. A opção 1 imprime os passos, inclusive a duplicação de C.
- **minerar / validar** — o cabeçalho contém o hash do bloco anterior, a raiz Merkle, a quantidade de transações e o nonce. O minerador tenta valores de nonce até SHA256(cabeçalho) ficar *estritamente menor* que o target. O número de ordem pertence à carteira, não ao bloco. Compare o começo do hash vencedor com o target exibido pela opção 1. Para experimentar uma dificuldade menor, troque o segundo byte do target de 0x10 para 0x80 e recompile.
- **contrato_video / aplicar / abrir_video** — `contrato_video` monta o pagamento e solicita a mineração; `aplicar` exige que o valor enviado ao contrato seja exatamente uma moeda; `abrir_video` abre a URL depois da confirmação. A transferência pode ser conferida novamente no histórico sem abrir o navegador outra vez. Se o navegador falhar, o pagamento continua registrado. Para mudar o vídeo, edite a constante `url`.

Para acompanhar o código, comece pelas structs `Transacao`, `Bloco` e
`Estado`. Depois leia `pagar`/`aplicar`, `merkle`, `hash_bloco`,
`validar`/`minerar` e, por último, `main`. Repare que a validação recalcula
a raiz e o hash; ela não confia apenas nos valores guardados no bloco.

A simulação usa um único processo, até 32 blocos e duas carteiras geradas na inicialização. A cadeia e as chaves ficam em memória. Reiniciar começa outra demonstração.
