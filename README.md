Hi. If you are from Close about my job application, here is the code I used to solve "What can you tell us about our infrastructure by examining our system’s perimeter? (URLs, DNS records, etc) Please feel free to actually query our DNS records, make real requests against our URLs & endpoints, and generally have a good look around. Let us know what you find!"

I spent a few hours building this. 

Pls don't auto-reject my application

Install dependencies 

` pip install dnspython httpx cryptography tldextract
`
Run the program

`python perimeter_recon.py --domain example.com --out myresults`


