#from django.test import TestCase

# Create your tests here.
import csv
import os
def create_phish_csv_message():
    file_path = os.path.join('api', 'phish_messages.csv')

    #if os.path.exists(file_path):
    lines = []
    with open("api/phish_message_text.txt", 'r') as f:
        index = 0
        lines.append(["Index", "Corpus", "Label"])
        for l in f:
            if l.strip(" ") != "":
                l = l.strip("\n")
                l = l.split('\t')
                lines.append([index, l[0].strip('"'), l[1].strip('"')])

            index += 1
    print(lines)
    with open(file_path, 'w') as csvfile:
        csvwriter = csv.writer(csvfile)
        
        for line in lines:
            
            csvwriter.writerow(line)
            print(line)

            
            
    #else:
    #    print("Path Error")

create_phish_csv_message()
