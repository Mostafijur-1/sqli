from flask import Flask, jsonify, request, session, redirect, url_for
import numpy as np
import pandas as pd
import numpy as np
from sklearn import linear_model
import joblib
from bs4 import BeautifulSoup
import re
import pickle
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.preprocessing import StandardScaler
from scipy.sparse import hstack
import os



import flask
app = Flask(__name__)
app.secret_key = 'kjhgfjkjl56iuf5678'  

# Dummy user database
DUMMY_USERS = {
    'khalil': 'khalil123',
    'nazrul': 'nazrul123',
    'mostafij': 'mostafij123',
    'test': 'test123'
}


@app.route('/')
def hello_world():
    return redirect(url_for('index'))


@app.route('/index')
def index():
    return flask.render_template('index.html')


@app.route('/query-test')
def query_test():
    return flask.render_template('query_test.html')


@app.route('/welcome')
def welcome():
    # Check if user is logged in
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    return flask.render_template('welcome.html')


def preprocess(query):
    preprocessed_query = []
    
    def process(x,pattern):
        r = re.compile(pattern)
        l = r.findall(x)
        return len(l)
    
    def combined_keywords(x):
        r = re.compile(r'null')
        m = re.compile(r'chr')
        n = re.compile(r'char')
        l = r.findall(x)
        k = m.findall(x)
        j = n.findall(x)
        return len(l) + len(k) + len(j)
    
    def genuine(x):
        count = 0
        genuine_keys = ['select','top','order','fetch','join','avg','count','sum','rows']
        for i in x.split():
            if(i in genuine_keys):
                count = count + 1
        return count
    
    preprocessed_query.append(process(query,"'"))
    preprocessed_query.append(process(query,'"'))
    preprocessed_query.append(process(query,"[!\"#$%&\'()*+,-.\/:;<=>?@[\\]^_`{|}~]"))
    preprocessed_query.append(process(query,'(--)'))
    preprocessed_query.append(process(query,'(\/\*)'))
    preprocessed_query.append(process(query,'\s+'))
    preprocessed_query.append(process(query,"%"))
    preprocessed_query.append(process(query,'\snot\s|\sand\s|\sor\s|\sxor\s|&&|\|\||!'))
    preprocessed_query.append(process(query,"'\+|-|[^\/]\*|\/[^\*]'"))
    preprocessed_query.append(process(query,"null"))
    preprocessed_query.append(process(query,'0[xX][0-9a-fA-F]+\s'))
    preprocessed_query.append(process(query,'[a-zA-Z]'))
    preprocessed_query.append(process(query,'[0-9]'))
    preprocessed_query.append(combined_keywords(query))
    preprocessed_query.append(genuine(query))
    
    return preprocessed_query


def is_sql_injection(query):
    """
    Function to detect if a given SQL query is a SQL injection attack
    Returns True if it's a SQL injection, False otherwise
    """
    try:
        # First, try the ML model (primary detection)
        li = []
        query_lower = query.lower()  # converting query to lowercase
        arr = preprocess(query_lower)  # preprocessing the query
        li.append(query_lower)

        with open('train_bow','rb') as f:
             train_bow = pickle.load(f)
        unigram_bow = train_bow.transform(li)

        combine = hstack((unigram_bow, np.array(arr).reshape(1, -1)))

        # loading the model
        xgboost_model = joblib.load('saved_model.pkl')

        # predicting the output from the loaded model
        predict = xgboost_model.predict(combine)

        # If ML model detects SQL injection, return True
        if predict[0] == 1:
            return True
        
        # For demo purposes: add simple fallback for basic authentication bypass patterns
        # that users might try but the model might not catch due to training data differences
        demo_patterns = [
            "' or '1'='1'",
            "' or 1=1",
            "' or true",
            "admin'--",
            "' or 1=1--",
            "' or 1=1#",
            "' union select",
            "'; drop table",
            "'; delete from"
        ]
        
        for pattern in demo_patterns:
            if pattern in query_lower:
                return True
        
        # Return False if neither ML model nor patterns detected injection
        return False
    except Exception as e:
        print(f"Error in SQL injection detection: {e}")
        return False


def authenticate_user(username, password):
    """
    Authenticate user credentials
    Returns:
    - 'success': Valid credentials
    - 'sql_injection': SQL injection attempt detected
    - 'invalid': Invalid credentials
    """
    # Create a VULNERABLE SQL query by directly concatenating user input
    # This is intentionally insecure for demonstration purposes
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    
    # Check if it's a SQL injection attempt
    if is_sql_injection(query):
        return 'sql_injection'
    
    # Check if credentials are valid (dummy user check)
    if username in DUMMY_USERS and DUMMY_USERS[username] == password:
        return 'success'
    
    return 'invalid'
    

@app.route('/predict', methods=['POST'])
def predict():
    '''
    Handles login form submission with SQL injection detection
    '''
    to_predict_list = request.form.to_dict()
    username = to_predict_list.get('username', '').strip()
    password = to_predict_list.get('password', '')
    
    # Basic validation
    if not username or not password:
        return jsonify({
            'status': 'error',
            'title': 'Validation Error',
            'message': 'Please fill in all fields.'
        })
    
    # Create VULNERABLE query by direct concatenation (for display purposes)
    query = to_predict_list.get('query', "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'")
    
    # Authenticate the user
    auth_result = authenticate_user(username, password)
    
    if auth_result == 'sql_injection':
        # Log the blocked attempt (in real app, you'd log to security system)
        print(f"SECURITY ALERT: SQL Injection attempt blocked from user input: {username}")
        
        return jsonify({
            'status': 'sql_injection',
            'title': 'Access Blocked',
            'message': 'Suspicious activity detected. Your session has been terminated for security reasons.'
        })
    elif auth_result == 'success':
        session['logged_in'] = True
        session['username'] = username
        
        return jsonify({
            'status': 'success',
            'title': 'Login Successful',
            'message': 'Authentication successful. Redirecting to secure area...'
        })    
    else:
        return jsonify({
            'status': 'invalid',
            'title': 'Authentication Failed',
            'message': 'Invalid username or password. Please check your credentials and try again.'
        })


@app.route('/test-query', methods=['POST'])
def test_query():
    '''
    Handles direct SQL query testing for injection detection
    '''
    query = request.form.get('query', '').strip()
    
    if not query:
        return jsonify({
            'status': 'error',
            'title': 'Error',
            'message': 'Please enter a SQL query to test.'
        })
    
    # Test the query with the model
    is_sqli = is_sql_injection(query)
    
    if is_sqli:
        return jsonify({
            'status': 'sql_injection',
            'title': 'SQL Injection Detected',
            'message': '🚨 This query has been identified as a SQL injection attack!',
            'query': query
        })
    else:
        return jsonify({
            'status': 'safe',
            'title': 'Safe Query',
            'message': '✅ This query appears to be safe and not a SQL injection.',
            'query': query
        })


@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    session.pop('username', None)
    return redirect(url_for('index'))
    

  

    
        


if __name__ == '__main__':
    app.run(debug=False)
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
