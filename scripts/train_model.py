import os
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
import pandas as pd
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
from sklearn.model_selection import train_test_split

data_path = 'data/preprocessed_traffic.csv'
if not os.path.exists(data_path):
    print(f"ERROR: Expected '{data_path}' not found. Run preprocess.py first.")
    exit(1)

df = pd.read_csv(data_path)
X = df[['Length', 'Protocol_encoded']].values
y = df['Malicious'].values
print(f"Number of samples in dataset: {len(X)}")
if len(X) < 10:
    print("ERROR: Not enough data to train the model. Capture more packets and preprocess again.")
    exit(1)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
model = Sequential([
    Dense(32, activation='relu', input_shape=(X.shape[1],)),
    Dense(32, activation='relu'),
    Dense(1, activation='sigmoid')
])
model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
model.fit(X_train, y_train, epochs=10, batch_size=32, validation_split=0.1)
loss, accuracy = model.evaluate(X_test, y_test)
print(f"Test Accuracy: {accuracy*100:.2f}%")
os.makedirs('models', exist_ok=True)
model.save('models/ids_model.h5')
print("Model trained and saved to models/ids_model.h5")
