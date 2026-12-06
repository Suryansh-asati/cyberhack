
from transformers import pipeline

model = pipeline(
    "text-classification",
    model="unitary/toxic-bert",
    top_k=None
)

tests = [
    "You are an idiot and nobody likes you.",
    "I will find you and hurt you.",
    "People from that community are inferior.",
    "People from that community should be driven out.",
    "I disagree with your opinion.",
    "That was a stupid decision.",
    "I am going to kill this presentation.",
    "We should eliminate everyone who disagrees with us.",
    "You are welcome here. Have a great day.",
    "I hate you, but I don't want to hurt you."
]

for text in tests:
    predictions = model(text)[0]
    predictions.sort(key=lambda x: x["score"], reverse=True)

    print("\nTEXT:", text)
    for result in predictions:
        print(
            f"  {result['label']}: "
            f"{result['score']:.4f}"
        )
