// Solicita as declarações POSIX de posix_spawnp no modo C11 do compilador.
// Importante para executar o código do nosso contrato inteligente.
#define _POSIX_C_SOURCE 200809L

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

extern char **environ;
const int PAULA = 0, BEATRIZ = 1, VIDEO = 2;
enum { MAX_TX = 4, MAX_BLOCOS = 32 };
// 4 transações por bloco, até 32 blocos. 
const char *nome[] = {"Paula", "Beatriz", "Contrato de vídeo"};
const char url[] = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
typedef unsigned char Hash[32]; // Todo valor hash em SHA256 produz 32 bytes

typedef struct {
    // Os quatro campos abaixo são os bytes assinados, nesta ordem exata.
    unsigned char de, para, valor, ordem;
    // ordem é um contador por carteira: repetir uma transação assinada falha.
    unsigned char assinatura[64];
} Transacao;

typedef struct {
    // anterior liga este bloco ao precedente; raiz resume suas transações.
    // hash é o resultado da prova de trabalho sobre o cabeçalho.
    Hash anterior, raiz, hash;
    uint32_t nonce;
    int qtd;
    Transacao tx[MAX_TX];
} Bloco;

Bloco cadeia[MAX_BLOCOS]; // A cadeia é um vetor de blocos.
int altura; // Contagem de blocos na cadeia. 

EVP_PKEY *privada[2], *publica[2]; // Tipo de chave criada pela OpenSSL

typedef struct { 
    int saldo[3], proxima_ordem[2]; 
} Estado;

// Paula começa com 10 balinhacoins, Beatriz com 5, e o contrato com 0.
const Estado inicial = {{10, 5, 0}, {1, 1}};
Estado atual; // Será atualizado a cada bloco confirmado. 




void exigir(int ok) {
    if (!ok) { fputs("Falha na biblioteca criptográfica.\n", stderr); exit(1); }
} // Função geral que dá exit em caso de erro para diversas funções que chamaremos da OpenSSL. 

void criar_carteira(int pessoa) {
    // Guardamos a chave privada para assinar. O verificador só recebe a pública.
    unsigned char bytes[32];
    size_t tamanho = sizeof bytes;
    // Gera uma chave privada e guarda na carteira.
    privada[pessoa] = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"); 
    exigir(privada[pessoa] != NULL);
    // A partir da chave privada, uma chave pública derivada dela é criada.
    exigir(EVP_PKEY_get_raw_public_key(privada[pessoa], bytes, &tamanho) == 1);
    publica[pessoa] = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, bytes, tamanho);
    exigir(publica[pessoa] != NULL);
}

void mensagem(Transacao t, unsigned char m[4]) {
    // Gera a mensagem da transação.
    // Alterar qualquer um destes quatro campos invalida a assinatura.
    m[0] = t.de; m[1] = t.para; m[2] = t.valor; m[3] = t.ordem;
}

Transacao pagar(int de, int para, int valor, int ordem) {
    // Define parâmetros da transação.
    Transacao t = {.de = de, .para = para, .valor = valor, .ordem = ordem};
    unsigned char m[4];
    mensagem(t, m);
    // Gera o contexto de assinatura, assina a mensagem e guarda a assinatura na transação.
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t tamanho = sizeof t.assinatura;
    exigir(ctx != NULL);
    exigir(EVP_DigestSignInit(ctx, NULL, NULL, NULL, privada[de]) == 1);
    exigir(EVP_DigestSign(ctx, t.assinatura, &tamanho, m, sizeof m) == 1);
    EVP_MD_CTX_free(ctx);
    return t;
}

int aplicar(Estado *e, Transacao t) {
    // A ordem funciona como um contador por carteira. Repetir uma transação
    // assinada falha, pois o próximo número esperado já terá aumentado.

    // Condições de falha de uma transação
    if (t.de > BEATRIZ || t.para > VIDEO || t.de == t.para || !t.valor ||
        t.ordem != e->proxima_ordem[t.de] || e->saldo[t.de] < t.valor ||
        (t.para == VIDEO && t.valor != 1)) return 0;

    // Verifica a validade da assinatura. 
    unsigned char m[4];
    mensagem(t, m);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    exigir(ctx != NULL);
    exigir(EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, publica[t.de]) == 1);
    int ok = EVP_DigestVerify(ctx, t.assinatura, sizeof t.assinatura, m, sizeof m);
    EVP_MD_CTX_free(ctx);
    if (ok != 1) return 0;

    // Só chegamos aqui se a assinatura e as regras de saldo forem válidas.
    // Aplica a transação lida no bloco ao estado das nossas carteiras. 
    e->saldo[t.de] -= t.valor;
    e->saldo[t.para] += t.valor;
    e->proxima_ordem[t.de]++;
    return 1;
}

void mostrar_hash(const Hash h) {
    // Printa os bytes do hash em hexadecimal 
    // pois ele é uma sequência de bytes, não números. 
    for (int i = 0; i < 32; i++) printf("%02x", (unsigned)h[i]);
    putchar('\n');
}

void merkle(const Bloco *b, Hash raiz, int mostrar_passos) {

    // Constrói a árvore de Merkle sobre as transações de um bloco. 
    // A raiz da árvore é guardada no cabeçalho do bloco. 
    // Se alguma transação for alterada, a raiz muda e a prova de trabalho deixa de ser válida.

    Hash nivel[MAX_TX]; // Vetor de hashes para cada nível da árvore. 
    int n = b->qtd; // Número de transações no bloco.
    if (!n) {
        // A raiz de um bloco vazio é um hash SHA256 de zero bytes.
        SHA256((const unsigned char *)"", 0, raiz);
        if (mostrar_passos) puts("  Árvore vazia: raiz = SHA256(\"\")");
        return;
    }
    // No = SHA256(4 bytes da mensagem || 64 bytes da assinatura).
    // A assinatura também entra na árvore: ela faz parte da transação gravada.
    for (int i = 0; i < n; i++) {
        // Inclui todas as transações no vetor de hashes.
        unsigned char no[68];
        mensagem(b->tx[i], no);
        memcpy(no + 4, b->tx[i].assinatura, 64);
        SHA256(no, sizeof no, nivel[i]);
        if (mostrar_passos) {
            printf("  No %d = SHA256(transação %d): ", i, i);
            mostrar_hash(nivel[i]);
        }
    }
    int altura_nivel = 1;
    while (n > 1) {
    // Soma os hashes de dois em dois e coloca o resultado no próximo nível.
    // Para quando o nível só tem um nó (raiz). 
        for (int i = 0; i < n; i += 2) {
            unsigned char par[64];
            // O irmao é o hash ao lado no vetor ou ele mesmo. 
            int irmao = i + 1 < n ? i + 1 : i;
            // Adiciona os hashes no vetor par. 
            memcpy(par, nivel[i], 32);
            memcpy(par + 32, nivel[irmao], 32);
            // Calcula o hash para o novo nó a partir dos irmãos.
            SHA256(par, sizeof par, nivel[i / 2]);
            if (mostrar_passos) {
                printf("  Nível %d, par (%d, %d): ", altura_nivel, i, irmao);
                mostrar_hash(nivel[i / 2]);
            }
        }
        // O próximo nível tem metade do número de nós. 
        n = (n + 1) / 2;
        altura_nivel++;
    }
    // Cria o nó raiz. 
    memcpy(raiz, nivel[0], 32);

    // Note que essa árvore é estruturada como um vetor simples
    // e não como uma árvore binária com ponteiros
    // pois nos interessa os n primeiros nós do último nível, 
    // que são os hashes das transações
    // e o hash da raiz é o primeiro nó do último nível.
}

void hash_bloco(Bloco *b, Hash resultado) {
    // Cabeçalho = hash_cabeçalho anterior (32) || raiz Merkle (32) 
    // || quantidade (1) || nonce (4). Os quatro bytes do nonce vão do maior ao menor.
    // Mudar uma transação muda a raiz; mudar um bloco anterior muda o elo.
    // Nos dois casos, a prova de trabalho deixa de corresponder ao cabeçalho.
    unsigned char cabecalho[69];
    memcpy(cabecalho, b->anterior, 32);
    memcpy(cabecalho + 32, b->raiz, 32);
    cabecalho[64] = b->qtd;
    for (int i = 0; i < 4; i++) cabecalho[65+i] = b->nonce >> (24 - 8*i);
    // Preenchido o cabeçalho, calcula o seu hash e armazena em resultado. 
    SHA256(cabecalho, sizeof cabecalho, resultado);
}

// Target fixo: 0010 seguido de 60 zeros hexadecimais. Em média, 4096 tentativas.
const Hash target = {0x00, 0x10};

int validar(Bloco *b, Hash anterior, Estado *estado) {
    Hash raiz, hash;
    if (b->qtd < 0 || b->qtd > MAX_TX || memcmp(b->anterior, anterior, 32)) return 0;
    // Cria a árvore merkle do bloco
    merkle(b, raiz, 0);
    // Gera o hash do cabeçalho
    hash_bloco(b, hash);
    // Compara o hash do cabeçalho com a raiz da árvore, 
    // e verifica se o hash do cabeçalho é menor que o target. 
    if (memcmp(raiz, b->raiz, 32) || memcmp(hash, b->hash, 32) ||
        memcmp(hash, target, 32) >= 0) return 0;

    // Trabalhamos numa cópia: 
    //uma transação inválida no fim do bloco não pode
    // deixar as transações anteriores parcialmente aplicadas.
    Estado copia = *estado;
    // Aplica todas as transações do bloco ao estado. 
    //Se alguma falhar, o bloco é inválido.
    for (int i = 0; i < b->qtd; i++)
        if (!aplicar(&copia, b->tx[i])) return 0;
    *estado = copia;
    return 1;
}

int minerar(Bloco b) {
    // Efetivamente cria o bloco e adiciona à cadeia
    // após a prova de trabalho. 

    if (altura == MAX_BLOCOS) { puts("Cadeia cheia."); return 0; }
    // Conferir antes de acessar tx[] evita sair do vetor com um bloco malformado.
    if (b.qtd < 0 || b.qtd > MAX_TX) { puts("Quantidade inválida de transações."); return 0; }
    
    // Reconstituímos o estado desde o gênese antes de acrescentar um bloco.
    // Assim, alterações em blocos antigos também impedem novas confirmações.
    Estado conferido = inicial;
    Hash anterior = {0}; // O gênese aponta para 32 bytes zerados.
    for (int i = 0; i < altura; i++) {
        if (!validar(&cadeia[i], anterior, &conferido)) {
            printf("Histórico inválido no bloco %d.\n", i);
            return 0;
        }
        memcpy(anterior, cadeia[i].hash, sizeof anterior);
    }
    memcpy(b.anterior, anterior, 32);
    // Cria a árvore de merkle.
    merkle(&b, b.raiz, 0);
    // Prova de trabalho: testar nonces até o hash ser menor que o target.
    // SHA256 não permite prever qual nonce dará certo; tentamos um por um.
    for (b.nonce = 0; ; b.nonce++) {
        // Testa a criação de vários hashes até encontrar o nonce correto.
        hash_bloco(&b, b.hash);
        if (memcmp(b.hash, target, 32) < 0) break;
        if (b.nonce == UINT32_MAX) { puts("Nonces esgotados."); return 0; }
    }
    if (!validar(&b, anterior, &conferido)) { puts("Bloco rejeitado."); return 0; }
    // Adiciona bloco na cadeia.
    cadeia[altura++] = b;
    // Atualiza as carteiras. 
    atual = conferido;
    printf("Bloco %d confirmado com nonce %lu.\n", altura-1, (unsigned long)b.nonce);
    return 1;
}

void abrir_video(void) {
    // Código/regra do nosso contrato inteligente.
    // O pagamento já foi confirmado. 
    // O efeito externo só ocorre neste computador.
    // xdg-open usa o navegador padrão de um ambiente gráfico Linux.
    char *args[] = {"xdg-open", (char *)url, NULL};
    pid_t pid;
    int erro = posix_spawnp(&pid, args[0], NULL, NULL, args, environ);
    int status = 0;
    if (!erro) {
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) { erro = errno; break; }
        }
    }
    if (erro || !WIFEXITED(status) || WEXITSTATUS(status))
        printf("Falha ao abrir o navegador. Vídeo: %s\n", url);
    else puts("Pedido de abertura entregue ao navegador.");
}

void contrato_video(void) {
    // O contrato custa 1 balinhacoin.
    // A regra de preço é verificada em aplicar().
    if (!atual.saldo[PAULA]) {
        puts("Saldo insuficiente.");
        return;
    }

    Bloco b = {.qtd = 1};
    b.tx[0] = pagar(PAULA, VIDEO, 1, atual.proxima_ordem[PAULA]);

    // O vídeo é aberto somente se o bloco com o pagamento for confirmado.
    if (minerar(b)) abrir_video();
}

void consultar(void) {
    // Printa informações gerais sobre nossa
    // cadeia de blocos, transações e saldos. 
    Estado e = inicial;
    Hash anterior = {0};
    printf("Target exclusivo: "); mostrar_hash(target);
    for (int i = 0; i < altura; i++) {
        Bloco *b = &cadeia[i];
        if (!validar(b, anterior, &e)) { printf("Bloco %d inválido.\n", i); return; }
        printf("\nBloco %d | nonce %lu\n", i, (unsigned long)b->nonce);
        printf("Anterior: "); mostrar_hash(b->anterior);
        printf("Merkle:   "); mostrar_hash(b->raiz);
        printf("Hash:     "); mostrar_hash(b->hash);
        puts("Construção da árvore de Merkle:");
        Hash raiz_conferida;
        merkle(b, raiz_conferida, 1);
        printf("  Raiz recalculada: "); mostrar_hash(raiz_conferida);
        for (int j = 0; j < b->qtd; j++) {
            Transacao t = b->tx[j];
            printf("  %s -> %s | %u balinhacoin | ordem %u\n",
                   nome[t.de], nome[t.para], (unsigned)t.valor, (unsigned)t.ordem);
        }
        memcpy(anterior, b->hash, 32);
    }
    printf("Cadeia válida. Saldos: Paula %d | Beatriz %d | Contrato %d\n",
           e.saldo[PAULA], e.saldo[BEATRIZ], e.saldo[VIDEO]);
}

int main(void) {
    // Crias as carteiras, contrato e bloco de exemplo. 
    criar_carteira(PAULA);
    criar_carteira(BEATRIZ);
    atual = inicial;
    // Três pagamentos no segundo bloco mostram 
    // como tratar um nível ímpar na árvore.
    Bloco exemplo = {.qtd = 3};
    exemplo.tx[0] = pagar(PAULA, BEATRIZ, 2, 1);
    exemplo.tx[1] = pagar(BEATRIZ, PAULA, 1, 1);
    exemplo.tx[2] = pagar(PAULA, BEATRIZ, 1, 2);
    if (!minerar((Bloco){0}) || !minerar(exemplo)) return 1;


    // Menu para demonstração.
    char linha[32];
    while (1) {
        puts("\n1 Consultar cadeia e saldos\n2 Minerar bloco vazio\n"
             "3 Pagar 1 balinhacoin ao contrato e abrir vídeo\n0 Sair");
        if (!fgets(linha, sizeof linha, stdin)) break;
        linha[strcspn(linha, "\n")] = 0;
        if (!strcmp(linha, "0")) break;
        if (!strcmp(linha, "1")) consultar();
        else if (!strcmp(linha, "2")) minerar((Bloco){0});
        else if (!strcmp(linha, "3")) contrato_video();
        else puts("Escolha 0, 1, 2 ou 3.");
    }
    for (int i = 0; i < 2; i++) {
        EVP_PKEY_free(privada[i]);
        EVP_PKEY_free(publica[i]);
    }
    return 0;
}
