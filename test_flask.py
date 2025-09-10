from flask import Flask
app = Flask(__name__)

@app.route('/')
def hello():
    return 'WebSecure Pro Backend is Working!'

if __name__ == '__main__':
    app.run(debug=True)
