from flask import Flask, render_template
import sqlite3

app = Flask(__name__)


def buscar_do_banco():
    conexao = sqlite3.connect("cves.db")
    conexao.row_factory = sqlite3.Row
    cursor = conexao.cursor()
    cursor.execute(
        "SELECT id, descricao, nota, severidade, data_encontrado "
        "FROM cves ORDER BY nota DESC"
    )
    linhas = cursor.fetchall()
    conexao.close()
    return [dict(linha) for linha in linhas]


@app.route("/")
def home():
    cves = buscar_do_banco()
    return render_template("index.html", cves=cves)


if __name__ == "__main__":
    app.run(debug=True)