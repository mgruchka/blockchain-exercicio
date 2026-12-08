# Balinhacoin em C

Esta é uma simulação local para ler e executar em aula. Ela mostra como as
transações formam uma árvore de Merkle, como a raiz entra no hash de um bloco
e como cada bloco aponta para o anterior. Não há rede nem arquivos de dados:
as chaves e a cadeia são recriadas a cada execução.

Para acompanhar o código, comece pelas structs `Transacao`, `Bloco` e
`Estado`. Depois leia `pagar`/`aplicar`, `merkle`, `hash_bloco`,
`validar`/`minerar` e, por último, `main`. Repare que a validação recalcula
a raiz e o hash; ela não confia apenas nos valores guardados no bloco.

## Preparar e executar no Linux Mint

Abra um terminal no Linux Mint. Antes de compilar, atualize a lista de pacotes
e instale os arquivos de desenvolvimento do OpenSSL e o
`xdg-open` (usado para executar a regra do contrato):

```sh
sudo apt update
sudo apt install libssl-dev openssl xdg-utils
openssl version
```
Compile com:

``gcc balinhacoin.c -o balinhacoin -lcrypto``

A opção 3 abre o vídeo no navegador padrão; para demonstrá-la, execute o
programa numa sessão gráfica. Não é necessário atualizar todos os
pacotes do sistema com `apt upgrade` para compilar este exemplo.
