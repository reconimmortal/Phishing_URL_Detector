from detector import detect_phishing

url = input("Enter URL: ")

result = detect_phishing(url)

print("Result:", result)